param(
    [Parameter(Position=0)][string]$WorkspacePath,
    [switch]$NoBrowser
)

$ErrorActionPreference = 'Stop'
if (-not $WorkspacePath) {
    $WorkspacePath = Join-Path $PSScriptRoot 'Threat-Hunting-Workspace.json'
}
$WorkspacePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WorkspacePath)
if ([IO.Path]::GetExtension($WorkspacePath) -ine '.json') {
    throw 'Choose a workspace file ending in .json.'
}
if (-not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($WorkspacePath))) {
    throw 'The folder for the workspace JSON does not exist.'
}
$PagePath = Join-Path $PSScriptRoot 'Threat-Hunt-Workbench.html'
if (-not [IO.File]::Exists($PagePath)) {
    throw 'Extract the whole ZIP. Threat-Hunt-Workbench.html must be beside this launcher.'
}

Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

public sealed class WorkbenchLocalHost
{
    private const int MaxBodyBytes = 120 * 1024 * 1024;
    private const int MaxHeaderBytes = 16 * 1024;
    private readonly string workspace;
    private readonly string endpoint;
    private readonly string accessToken;
    private readonly byte[] page;
    private readonly string catalogDirectory;
    private const string CatalogPath = "/Schemas/";
    private static readonly HashSet<string> CatalogFiles = new HashSet<string>(StringComparer.Ordinal)
    {
        "HuntingTables.json", "EnterpriseATTACK.json", "ICSATTACK.json", "Hunts.json"
    };
    private readonly Mutex saves;
    private readonly SemaphoreSlim connections = new SemaphoreSlim(12);

    private WorkbenchLocalHost(string htmlPath, string workspacePath, int port)
    {
        workspace = workspacePath;
        catalogDirectory = Path.Combine(Path.GetDirectoryName(htmlPath), "Schemas");
        endpoint = "127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture);
        var random = new byte[32];
        using (var generator = RandomNumberGenerator.Create()) generator.GetBytes(random);
        accessToken = Hex(random);
        var html = File.ReadAllText(htmlPath);
        const string marker = "__WORKBENCH_STORAGE_TOKEN__";
        if (!html.Contains(marker)) throw new InvalidDataException("This HTML file does not support launcher storage.");
        page = Encoding.UTF8.GetBytes(html.Replace(marker, accessToken));
        // Two launchers pointing at the same Windows path share the write lock.
        var identity = Path.DirectorySeparatorChar == '\\' ? workspace.ToUpperInvariant() : workspace;
        saves = new Mutex(false, "ThreatHuntWorkbench_" + Hash(Encoding.UTF8.GetBytes(identity)));
    }

    public static void Run(string htmlPath, string workspacePath, bool openBrowser)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var server = new WorkbenchLocalHost(htmlPath, workspacePath, port);
            var url = "http://" + server.endpoint + "/";
            Console.WriteLine("Workbench: " + url);
            Console.WriteLine("Workspace JSON: " + workspacePath);
            Console.WriteLine("Keep this window open while working. Press Ctrl+C to stop.");
            if (openBrowser)
            {
                try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
                catch { Console.WriteLine("Open the Workbench URL in your browser."); }
            }
            while (true)
            {
                var client = listener.AcceptTcpClient();
                if (!server.connections.Wait(0)) { client.Close(); continue; }
                Task.Run(() =>
                {
                    try { server.Serve(client); }
                    finally { server.connections.Release(); }
                });
            }
        }
        finally { listener.Stop(); }
    }

    private void Serve(TcpClient client)
    {
        using (client)
        {
            client.ReceiveTimeout = 10000;
            client.SendTimeout = 10000;
            using (var network = client.GetStream())
            using (var input = new BufferedStream(network, 8192))
            {
                try { Route(input, network); }
                catch (InvalidDataException) { TryError(network, 400, "Invalid request."); }
                catch (UnauthorizedAccessException) { TryError(network, 500, "Access denied to workspace file."); }
                catch (IOException) { TryError(network, 500, "Could not read or write the workspace file."); }
                catch (Exception) { TryError(network, 500, "The launcher could not process the request."); }
            }
        }
    }

    private void Route(Stream input, Stream output)
    {
        var head = ReadHeaders(input);
        if (head == null) return;
        var lines = head.Split(new[] { "\r\n" }, StringSplitOptions.None);
        var request = lines[0].Split(' ');
        if (request.Length != 3 || request[2] != "HTTP/1.1")
        {
            Error(output, 400, "Invalid request line.");
            return;
        }
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < lines.Length; i++)
        {
            int delimiter = lines[i].IndexOf(':');
            if (delimiter <= 0) throw new InvalidDataException();
            var name = lines[i].Substring(0, delimiter);
            if (headers.ContainsKey(name)) throw new InvalidDataException();
            headers.Add(name, lines[i].Substring(delimiter + 1).Trim());
        }
        if (Header(headers, "Host") != endpoint)
        {
            Error(output, 403, "Unexpected host.");
            return;
        }
        if (request[0] == "GET" && request[1] == "/")
        {
            Send(output, 200, "text/html; charset=utf-8", page, "");
            return;
        }
        if (request[0] == "GET" && request[1].StartsWith(CatalogPath, StringComparison.Ordinal))
        {
            var name = request[1].Substring(CatalogPath.Length);
            if (!CatalogFiles.Contains(name))
            {
                Error(output, 404, "Unknown catalog.");
                return;
            }
            var path = Path.Combine(catalogDirectory, name);
            var file = new FileInfo(path);
            if (!file.Exists)
            {
                Error(output, 404, "Catalog missing from the extracted package.");
                return;
            }
            if (file.Length > 4 * 1024 * 1024)
            {
                Error(output, 413, "Catalog exceeds 4 MiB.");
                return;
            }
            Send(output, 200, "application/json; charset=utf-8", File.ReadAllBytes(path), "");
            return;
        }
        if (request[1] != "/api/workspace")
        {
            Error(output, 404, "Unknown path.");
            return;
        }
        if (Header(headers, "X-Workbench-Token") != accessToken ||
            (headers.ContainsKey("Origin") && Header(headers, "Origin") != "http://" + endpoint))
        {
            Error(output, 403, "Workspace access denied.");
            return;
        }
        if (request[0] == "GET")
        {
            var data = ReadWorkspace();
            Send(output, 200, "application/json; charset=utf-8", data ?? Encoding.UTF8.GetBytes("null"), WorkspaceHeaders(Tag(data)));
            return;
        }
        if (request[0] != "PUT")
        {
            Error(output, 405, "Use GET or PUT.");
            return;
        }
        int length;
        if (headers.ContainsKey("Transfer-Encoding") ||
            !Header(headers, "Content-Type").StartsWith("application/json", StringComparison.OrdinalIgnoreCase) ||
            !int.TryParse(Header(headers, "Content-Length"), NumberStyles.None, CultureInfo.InvariantCulture, out length) ||
            length <= 0)
        {
            Error(output, 400, "Expected a JSON request with a content length.");
            return;
        }
        if (length > MaxBodyBytes)
        {
            Error(output, 413, "Workspace JSON exceeds 120 MiB.");
            return;
        }
        var payload = new byte[length];
        for (int consumed = 0; consumed < length;)
        {
            int count = input.Read(payload, consumed, length - consumed);
            if (count == 0) throw new InvalidDataException();
            consumed += count;
        }

        bool locked = false;
        try
        {
            try { locked = saves.WaitOne(TimeSpan.FromSeconds(5)); }
            catch (AbandonedMutexException) { locked = true; }
            if (!locked) { Error(output, 503, "Workspace file is busy."); return; }
            var current = ReadWorkspace();
            if (Header(headers, "If-Match") != Tag(current))
            {
                Error(output, 409, "Workspace file changed. Reload first.");
                return;
            }
            SaveAtomically(payload, current != null);
            Send(output, 204, "application/json; charset=utf-8", new byte[0], WorkspaceHeaders(Tag(payload)));
        }
        finally { if (locked) saves.ReleaseMutex(); }
    }

    private byte[] ReadWorkspace()
    {
        try
        {
            using (var file = File.Open(workspace, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                if (file.Length > MaxBodyBytes) throw new IOException("Workspace file exceeds 120 MiB.");
                using (var data = new MemoryStream())
                {
                    var buffer = new byte[8192];
                    int count;
                    while ((count = file.Read(buffer, 0, buffer.Length)) != 0)
                    {
                        if (data.Length + count > MaxBodyBytes) throw new IOException("Workspace file exceeds 120 MiB.");
                        data.Write(buffer, 0, count);
                    }
                    return data.ToArray();
                }
            }
        }
        catch (FileNotFoundException) { return null; }
    }

    private void SaveAtomically(byte[] payload, bool exists)
    {
        var folder = Path.GetDirectoryName(workspace);
        var temp = Path.Combine(folder, ".workbench-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(payload, 0, payload.Length);
                file.Flush(true);
            }
            if (exists) File.Replace(temp, workspace, null);
            else File.Move(temp, workspace);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }

    private string WorkspaceHeaders(string tag)
    {
        return "ETag: " + tag + "\r\nX-Workspace-Name: " + Uri.EscapeDataString(Path.GetFileName(workspace)) + "\r\n";
    }

    private static string ReadHeaders(Stream stream)
    {
        using (var buffer = new MemoryStream())
        {
            int tail = 0;
            while (buffer.Length < MaxHeaderBytes)
            {
                int value = stream.ReadByte();
                if (value < 0)
                {
                    if (buffer.Length == 0) return null;
                    throw new InvalidDataException();
                }
                if (value == 0 || value > 127) throw new InvalidDataException();
                buffer.WriteByte((byte)value);
                tail = (tail << 8) | value;
                if (tail == 0x0d0a0d0a)
                    return Encoding.ASCII.GetString(buffer.GetBuffer(), 0, (int)buffer.Length - 4);
            }
            throw new InvalidDataException();
        }
    }

    private static string Header(Dictionary<string,string> headers, string key)
    {
        string value;
        return headers.TryGetValue(key, out value) ? value : "";
    }

    private static string Tag(byte[] data) { return "\"" + (data == null ? "missing" : Hash(data)) + "\""; }
    private static string Hash(byte[] data) { using (var sha = SHA256.Create()) return Hex(sha.ComputeHash(data)); }
    private static string Hex(byte[] data) { return BitConverter.ToString(data).Replace("-", "").ToLowerInvariant(); }

    private static void TryError(Stream stream, int status, string message)
    {
        try { Error(stream, status, message); } catch (IOException) { }
    }

    private static void Error(Stream stream, int status, string message)
    {
        Send(stream, status, "text/plain; charset=utf-8", Encoding.UTF8.GetBytes(message), "");
    }

    private static void Send(Stream stream, int status, string contentType, byte[] body, string extra)
    {
        var label = status == 200 ? "OK" : status == 204 ? "No Content" : "Error";
        var header = "HTTP/1.1 " + status.ToString(CultureInfo.InvariantCulture) + " " + label +
            "\r\nContent-Type: " + contentType + "\r\nContent-Length: " + body.Length.ToString(CultureInfo.InvariantCulture) +
            "\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n" +
            "X-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n" + extra + "\r\n";
        var bytes = Encoding.ASCII.GetBytes(header);
        stream.Write(bytes, 0, bytes.Length);
        if (body.Length > 0) stream.Write(body, 0, body.Length);
        stream.Flush();
    }
}
'@
[WorkbenchLocalHost]::Run($PagePath, $WorkspacePath, -not $NoBrowser)
