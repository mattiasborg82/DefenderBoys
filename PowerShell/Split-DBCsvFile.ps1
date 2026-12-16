function Split-DBCsvFile {
    <#
    .SYNOPSIS
    Splits a CSV into two files with the original header in each.

    .DESCRIPTION
    Defender Boys Split-DBCsvFile Splits by data record count, putting the extra record in part 1 when
    the count is odd. Records stay in order and quoted line breaks are
    preserved. The source is read twice with bounded memory for data rows.

    The output files are created beside the source as <name>_part1.csv
    and <name>_part2.csv. Existing output files cause the function to stop.

    .PARAMETER Encoding
    Encoding to use when the source has no byte order mark. Defaults to
    UTF-8. A recognized byte order mark takes precedence.

    .EXAMPLE
    Split-DBCsvFile -Path 'C:\Logs\firewall.csv'

    .EXAMPLE
    Split-DBCsvFile -Path 'C:\Logs\firewall.csv' -Delimiter ';'
    #>

    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [Alias('LiteralPath')]
        [string]$Path,

        [char]$Delimiter = ',',

        [System.Text.Encoding]$Encoding = [System.Text.UTF8Encoding]::new($false, $true)
    )

    if ($Delimiter -in [char]'"', [char]"`r", [char]"`n", [char]0) {
        throw 'Choose a delimiter other than a quote, line break, or NUL.'
    }

    $source = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($source -isnot [System.IO.FileInfo]) {
        throw 'Path must point to a file on the filesystem.'
    }

    $baseName = [System.IO.Path]::GetFileNameWithoutExtension($source.Name)
    $part1 = Join-Path $source.DirectoryName "${baseName}_part1.csv"
    $part2 = Join-Path $source.DirectoryName "${baseName}_part2.csv"

    if (-not ('CsvFileSplitter.Splitter' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Globalization;
using System.IO;
using System.Text;

namespace CsvFileSplitter
{
    public static class Splitter
    {
        private const int BufferSize = 65536;

        public static long[] Split(string source, string part1, string part2,
                                   char delimiter, Encoding encoding)
        {
            bool createdPart1 = false;
            bool createdPart2 = false;

            try
            {
                using (var input = new FileStream(source, FileMode.Open, FileAccess.Read,
                                                  FileShare.Read, BufferSize,
                                                  FileOptions.SequentialScan))
                {
                    var header = new StringBuilder();
                    long count = 0;
                    using (var reader = OpenReader(input, encoding))
                    using (var headerWriter = new StringWriter(header, CultureInfo.InvariantCulture))
                    {
                        if (!ReadRecord(reader, delimiter, headerWriter))
                            throw new InvalidDataException("The CSV is empty and has no header.");

                        while (ReadRecord(reader, delimiter, null))
                            count++;
                    }

                    long firstCount = count / 2 + count % 2;
                    input.Position = 0;

                    using (var reader = OpenReader(input, encoding))
                    {
                        ReadRecord(reader, delimiter, null);
                        Encoding outputEncoding = reader.CurrentEncoding;
                        string headerText = header.ToString();

                        using (var firstFile = OpenOutput(part1))
                        {
                            createdPart1 = true;
                            using (var secondFile = OpenOutput(part2))
                            {
                                createdPart2 = true;
                                using (var first = new StreamWriter(firstFile, outputEncoding, BufferSize))
                                using (var second = new StreamWriter(secondFile, outputEncoding, BufferSize))
                                {
                                    first.Write(headerText);
                                    second.Write(headerText);

                                    for (long row = 0; row < count; row++)
                                    {
                                        TextWriter writer = row < firstCount ? first : second;
                                        if (!ReadRecord(reader, delimiter, writer))
                                            throw new IOException("The source CSV changed during the split.");
                                    }

                                    if (reader.Peek() != -1)
                                        throw new IOException("The source CSV changed during the split.");
                                }
                            }
                        }
                    }

                    return new[] { firstCount, count - firstCount };
                }
            }
            catch
            {
                if (createdPart2)
                    File.Delete(part2);
                if (createdPart1)
                    File.Delete(part1);
                throw;
            }
        }

        private static StreamReader OpenReader(Stream input, Encoding encoding)
        {
            return new StreamReader(input, encoding, true, BufferSize, true);
        }

        private static FileStream OpenOutput(string path)
        {
            return new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                                  BufferSize, FileOptions.SequentialScan);
        }

        private static bool ReadRecord(StreamReader reader, char delimiter, TextWriter output)
        {
            bool hasData = false;
            bool atFieldStart = true;
            bool inQuotes = false;
            int next;

            while ((next = reader.Read()) != -1)
            {
                hasData = true;
                char current = (char)next;
                if (output != null)
                    output.Write(current);

                if (inQuotes)
                {
                    if (current == '"')
                    {
                        if (reader.Peek() == '"')
                        {
                            reader.Read();
                            if (output != null)
                                output.Write('"');
                        }
                        else
                        {
                            inQuotes = false;
                        }
                    }
                }
                else if (current == '\r' || current == '\n')
                {
                    if (current == '\r' && reader.Peek() == '\n')
                    {
                        reader.Read();
                        if (output != null)
                            output.Write('\n');
                    }

                    return true;
                }
                else
                {
                    if (atFieldStart && current == '"')
                        inQuotes = true;

                    atFieldStart = current == delimiter;
                }
            }

            if (inQuotes)
                throw new InvalidDataException("The CSV ends inside a quoted field.");

            return hasData;
        }
    }
}
'@
    }

    $counts = [CsvFileSplitter.Splitter]::Split(
        $source.FullName, $part1, $part2, $Delimiter, $Encoding
    )

    [pscustomobject]@{ Path = $part1; DataRows = $counts[0] }
    [pscustomobject]@{ Path = $part2; DataRows = $counts[1] }
}
