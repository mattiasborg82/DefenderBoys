function Get-AllASEP {
    <# DefenderBoys - https://blog.sec-labs.com #>
    [CmdletBinding()]
    param(
        [switch]$IncludeScheduledTaskXml = $true 
    )

    function Add-Result {
        param($src, $path, $name, $value, $sid, $account, $notes)
        [PSCustomObject]@{
            Timestamp = (Get-Date).ToString("o")
            Source    = $src
            Path      = $path
            ItemName  = $name
            ItemValue = $value
            SID       = $sid
            Account   = $account
            Notes     = $notes
        }
    }

    $results = [System.Collections.Generic.List[object]]::new()
    function SidToAccount {
        param($sid)
        if (-not $sid) { return $null }
        try {
            $nt = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value
            return $nt
        } catch {
            return $null
        }
    }

    

    
    $machineKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices",
        "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components",
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",        
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects",
        "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",       
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager"           
    )

    foreach ($key in $machineKeys) {
        try {
            $item = Get-Item -LiteralPath $key -ErrorAction Stop

            $vals = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
            if ($vals) {
                $vals.PSObject.Properties | Where-Object { $_.Name -ne "PSPath" -and $_.Value -ne $null } |
                    ForEach-Object {
                        $results.Add((Add-Result -src "MachineReg" -path $key -name $_.Name -value $_.Value -sid $null -account "LOCAL MACHINE" -notes "machine-level ASEP"))
                    }
            } else {
                $results.Add((Add-Result -src "MachineReg" -path $key -name "(key exists)" -value "" -sid $null -account "LOCAL MACHINE" -notes "key present, no enumerable values"))
            }
        } catch {}
    }

    try {
        $known = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -ErrorAction SilentlyContinue
        if ($known) {
            if ($known.KnownDLLs) {
                $results.Add((Add-Result -src "MachineReg" -path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs" -name "KnownDLLs" -value $known.KnownDLLs -sid $null -account "LOCAL MACHINE" -notes "DLL search-order"))
            }
            if ($known.BootExecute) {
                $results.Add((Add-Result -src "MachineReg" -path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute" -name "BootExecute" -value $known.BootExecute -sid $null -account "LOCAL MACHINE" -notes "boot execute commands"))
            }
        }
    } catch {}

    try {
        $appInit = Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" -ErrorAction SilentlyContinue
        if ($appInit -and $appInit.AppInit_DLLs) {
            $results.Add((Add-Result -src "MachineReg" -path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" -name "AppInit_DLLs" -value $appInit.AppInit_DLLs -sid $null -account "LOCAL MACHINE" -notes "AppInit DLLs"))
        }
    } catch {}

    try {
        Get-ChildItem -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" -ErrorAction SilentlyContinue |
            ForEach-Object {
                $ifeoVals = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
                $ifeoVals.PSObject.Properties | Where-Object { $_.Name -in @("Debugger","GlobalFlag") } | ForEach-Object {
                    $results.Add((Add-Result -src "IFEO" -path $_.PSPath -name $_.Name -value $_.Value -sid $null -account "LOCAL MACHINE" -notes "IFEO hijack"))
                }
            }
    } catch {}

    try {
        $classRoots = @("HKLM:\SOFTWARE\Classes\CLSID", "HKCU:\Software\Classes\CLSID")
        foreach ($cr in $classRoots) {
            Get-ChildItem -LiteralPath $cr -ErrorAction SilentlyContinue | ForEach-Object {
                $inproc = Join-Path -Path $_.PSPath -ChildPath "InprocServer32"
                try {
                    $val = (Get-ItemProperty -LiteralPath $inproc -ErrorAction Stop)."(default)"
                    if ($val) {
                        $results.Add((Add-Result -src "COM_CLSID" -path $inproc -name "(Default)" -value $val -sid $null -account "LOCAL MACHINE/USER" -notes "COM InprocServer32"))
                    }
                } catch {}
            }
        }

        Get-ChildItem -LiteralPath "HKLM:\SOFTWARE\Classes\AppID" -ErrorAction SilentlyContinue | ForEach-Object {
            $vals = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
            $vals.PSObject.Properties | Where-Object { $_.Name -ne "PSPath" -and $_.Value } | ForEach-Object {
                $results.Add((Add-Result -src "COM_AppID" -path $_.PSPath -name $_.Name -value $_.Value -sid $null -account "LOCAL MACHINE" -notes "COM AppID entry"))
            }
        }
    } catch {}

    try {
        $pm = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors" -ErrorAction SilentlyContinue
        if ($pm) {
            Get-ChildItem -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors" -ErrorAction SilentlyContinue | ForEach-Object {
                $results.Add((Add-Result -src "PrintMonitor" -path $_.PSPath -name $_.PSChildName -value "" -sid $null -account "LOCAL MACHINE" -notes "print monitor (possible driver)"))
            }
        }
    } catch {}

    try {
        Get-ChildItem -LiteralPath "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components" -ErrorAction SilentlyContinue | ForEach-Object {
            $vals = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
            $results.Add((Add-Result -src "ActiveSetup" -path $_.PSPath -name "StubPath" -value $vals.StubPath -sid $null -account "LOCAL MACHINE" -notes "Active Setup installed component"))
        }
    } catch {}

    try {
        Get-ChildItem -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths" -ErrorAction SilentlyContinue | ForEach-Object {
            $vals = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
            $results.Add((Add-Result -src "AppPaths" -path $_.PSPath -name "(Default)" -value $vals."(default)" -sid $null -account "LOCAL MACHINE" -notes "App Path"))
        }
    } catch {}

    try {
        Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
            $svc = $_
            $results.Add((Add-Result -src "Service" -path "Service:$($svc.Name)" -name $svc.DisplayName -value $svc.PathName -sid $null -account "Service" -notes ("StartMode={0}; State={1}; ServiceType={2}" -f $svc.StartMode, $svc.State, $svc.ServiceType)))
        }
    } catch {}

    try {
        Get-ChildItem -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services" -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                $props = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction Stop
                if ($props.Type -eq 1 -or $props.Type -match "Kernel") {
                    $results.Add((Add-Result -src "Driver" -path $_.PSPath -name "ImagePath" -value $props.ImagePath -sid $null -account "LOCAL MACHINE" -notes "kernel driver"))
                } else {
                    $results.Add((Add-Result -src "ServiceReg" -path $_.PSPath -name "ImagePath" -value $props.ImagePath -sid $null -account "LOCAL MACHINE" -notes ("Start={0}; Type={1}" -f $props.Start, $props.Type)))
                }
            } catch {}
        }
    } catch {}

    
    try {
        Get-ChildItem -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services" -ErrorAction SilentlyContinue | ForEach-Object {
            $paramsPath = Join-Path -Path $_.PSPath -ChildPath "Parameters"
            try {
                $params = Get-ItemProperty -LiteralPath $paramsPath -ErrorAction Stop
                $results.Add((Add-Result -src "ServiceParams" -path $paramsPath -name "(values)" -value ($params.PSObject.Properties | Where-Object { $_.Name -ne "PSPath" } | ForEach-Object { "$($_.Name)=$($_.Value)" } -join "; ") -sid $null -account "LOCAL MACHINE" -notes "service params"))
            } catch {}
        }
    } catch {}

   
    try {
        Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
            $actions = ($_.Actions | ForEach-Object { ($_.Execute) + " " + ($_.Arguments) }) -join "; "
            $results.Add((Add-Result -src "ScheduledTask" -path ($_.TaskName) -name ($_.TaskPath) -value $actions -sid $null -account "SYSTEM/ALL" -notes "registered scheduled task"))
        }
    } catch {}

    if ($IncludeScheduledTaskXml -and (Test-Path "$env:windir\System32\Tasks")) {
        try {
            Get-ChildItem -LiteralPath "$env:windir\System32\Tasks" -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
                try {
                    $xml = [xml](Get-Content -LiteralPath $_.FullName -ErrorAction Stop)
                    $actions = $xml.Task.Actions | Out-String
                    $results.Add((Add-Result -src "ScheduledTaskXML" -path $_.FullName -name $_.Name -value $actions -sid $null -account "SYSTEM/ALL" -notes "task XML content"))
                } catch {}
            }
        } catch {}
    }

    try {
        Get-WmiObject -Namespace root\subscription -Class __EventFilter -ErrorAction SilentlyContinue | ForEach-Object {
            $results.Add((Add-Result -src "WMI_EventFilter" -path $_.__PATH -name $_.Name -value $_.Query -sid $null -account "WMI" -notes "EventFilter"))
        }
        Get-WmiObject -Namespace root\subscription -Class __EventConsumer -ErrorAction SilentlyContinue | ForEach-Object {
            $results.Add((Add-Result -src "WMI_EventConsumer" -path $_.__PATH -name $_.Name -value ($_.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" } -join "; ") -sid $null -account "WMI" -notes "EventConsumer"))
        }
        Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding -ErrorAction SilentlyContinue | ForEach-Object {
            $results.Add((Add-Result -src "WMI_Binding" -path $_.__PATH -name $_.Name -value ($_.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" } -join "; ") -sid $null -account "WMI" -notes "Filter->Consumer binding"))
        }
    } catch {}

    
        $hkuRoots = Get-ChildItem -LiteralPath "HKU:" -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch "Classes$" } 
        foreach ($hku in $hkuRoots) {
            $sid = $hku.PSChildName
            if ($sid -match "_Classes$") { continue }
            $account = SidToAccount -sid $sid

            $userKeys = @(
                "HKU:\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "HKU:\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                "HKU:\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
                "HKU:\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                "HKU:\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
                "HKU:\$sid\Software\Classes\CLSID", 
                "HKU:\$sid\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"
            )

            foreach ($uk in $userKeys) {
                try {
                    $vals = Get-ItemProperty -LiteralPath $uk -ErrorAction Stop
                    $vals.PSObject.Properties | Where-Object { $_.Name -ne "PSPath" -and $_.Value -ne $null } | ForEach-Object {
                        $results.Add((Add-Result -src "UserReg" -path $uk -name $_.Name -value $_.Value -sid $sid -account $account -notes "per-user ASEP"))
                    }
                } catch {}
            }

            
            try {
                $profilePath = (Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -ErrorAction Stop).ProfileImagePath
            } catch {
                
                if ($account) {
                    $username = $account.Split("\")[-1]
                    $profilePath = Join-Path -Path $env:SystemDrive -ChildPath "Users\$username"
                } else {
                    $profilePath = $null
                }
            }

            if ($profilePath -and (Test-Path $profilePath)) {
                $userStartup = Join-Path -Path $profilePath -ChildPath "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
                if (Test-Path $userStartup) {
                    Get-ChildItem -LiteralPath $userStartup -File -ErrorAction SilentlyContinue | ForEach-Object {
                        $results.Add((Add-Result -src "UserStartupFolder" -path $_.FullName -name $_.Name -value $_.FullName -sid $sid -account $account -notes "per-user Startup folder"))
                    }
                }
                $recents = Join-Path -Path $profilePath -ChildPath "AppData\Roaming\Microsoft\Windows\Recent"
                if (Test-Path $recents) {
                    $results.Add((Add-Result -src "UserRecentFolder" -path $recents -name "(exists)" -value "" -sid $sid -account $account -notes "Recent folder present"))
                }
            }
        }
    } catch {}

    $globalStart = @(
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" 
        
    )
    foreach ($g in $globalStart) {
        try {
            if (Test-Path $g) {
                Get-ChildItem -LiteralPath $g -File -ErrorAction SilentlyContinue | ForEach-Object {
                    $results.Add((Add-Result -src "GlobalStartupFolder" -path $_.FullName -name $_.Name -value $_.FullName -sid $null -account "ALL_USERS" -notes "Startup folder"))
                }
            }
        } catch {}
    }

   
    try {
        Get-ChildItem -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services" -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                $p = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction Stop
                foreach ($n in $p.PSObject.Properties) {
                    if ($n.Name -match "ScheduledTask|Trigger|TriggerData") {
                        $results.Add((Add-Result -src "ServiceScheduledTaskEntry" -path $_.PSPath -name $n.Name -value $n.Value -sid $null -account "SERVICE" -notes "service->task link"))
                    }
                }
            } catch {}
        }
    } catch {}

    try {
        $sa1 = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
        $sa2 = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"
        foreach ($sa in @($sa1,$sa2)) {
            try {
                $vals = Get-ItemProperty -LiteralPath $sa -ErrorAction Stop
                $vals.PSObject.Properties | Where-Object { $_.Name -ne "PSPath" } | ForEach-Object {
                    $results.Add((Add-Result -src "StartupApproved" -path $sa -name $_.Name -value $_.Value -sid $null -account "LOCAL MACHINE" -notes "StartupApproved entry"))
                }
            } catch {}
        }

    } catch {}

    try {
        $ssodl = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad"
        $vals = Get-ItemProperty -LiteralPath $ssodl -ErrorAction SilentlyContinue
        if ($vals) {
            $vals.PSObject.Properties | Where-Object { $_.Name -ne "PSPath" } | ForEach-Object {
                $results.Add((Add-Result -src "ShellServiceObjectDelayLoad" -path $ssodl -name $_.Name -value $_.Value -sid $null -account "LOCAL MACHINE" -notes "Explorer Shell autoload"))
            }
        }
    } catch {}

    try {
        $kd32 = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -ErrorAction SilentlyContinue
        if ($kd32.KnownDLLs32) {
            $results.Add((Add-Result -src "KnownDLLs32" -path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -name "KnownDLLs32" -value $kd32.KnownDLLs32 -sid $null -account "LOCAL MACHINE" -notes "KnownDLLs32"))
        }
    } catch {}

    $edrKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows Defender\",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
    )
    foreach ($ek in $edrKeys) {
        try {
            $vals = Get-ItemProperty -LiteralPath $ek -ErrorAction SilentlyContinue
            if ($vals) {
                $vals.PSObject.Properties | Where-Object { $_.Name -ne "PSPath" } | ForEach-Object {
                    $results.Add((Add-Result -src "EDR_AV" -path $ek -name $_.Name -value $_.Value -sid $null -account "LOCAL MACHINE" -notes "EDR/AV or related"))
                }
            }
        } catch {}
    }

    try {
        $commonAutomatic = "$env:APPDATA\Microsoft\Windows\Recent\AutomaticDestinations"
        if (Test-Path $commonAutomatic) {
            $results.Add((Add-Result -src "AutomaticDestinations" -path $commonAutomatic -name "(exists)" -value "" -sid $null -account "CURRENT_USER" -notes "jump lists / taskbar autoload artifacts"))
        }
    } catch {}

    return ,($results | Select-Object Timestamp, Source, Path, ItemName, ItemValue, SID, Account, Notes)
}
function Get-AllASEP {
    [CmdletBinding()]
    param(
        [switch]$IncludeScheduledTaskXml = $true  
    )

    
    function Add-Result {
        param($src, $path, $name, $value, $sid, $account, $notes)
        [PSCustomObject]@{
            Timestamp = (Get-Date).ToString("o")
            Source    = $src
            Path      = $path
            ItemName  = $name
            ItemValue = $value
            SID       = $sid
            Account   = $account
            Notes     = $notes
        }
    }

    $results = [System.Collections.Generic.List[object]]::new()

    
    function SidToAccount {
        param($sid)
        if (-not $sid) { return $null }
        try {
            $nt = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value
            return $nt
        } catch {
            return $null
        }
    }

    

    
    $machineKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices",
        "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components",
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",          
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects",
        "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",         
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager"             
    )

    foreach ($key in $machineKeys) {
        try {
            $item = Get-Item -LiteralPath $key -ErrorAction Stop
            
            $vals = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
            if ($vals) {
                $vals.PSObject.Properties | Where-Object { $_.Name -ne "PSPath" -and $_.Value -ne $null } |
                    ForEach-Object {
                        $results.Add((Add-Result -src "MachineReg" -path $key -name $_.Name -value $_.Value -sid $null -account "LOCAL MACHINE" -notes "machine-level ASEP"))
                    }
            } else {
                
                $results.Add((Add-Result -src "MachineReg" -path $key -name "(key exists)" -value "" -sid $null -account "LOCAL MACHINE" -notes "key present, no enumerable values"))
            }
        } catch {}
    }

    
    try {
        $known = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -ErrorAction SilentlyContinue
        if ($known) {
            if ($known.KnownDLLs) {
                $results.Add((Add-Result -src "MachineReg" -path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs" -name "KnownDLLs" -value $known.KnownDLLs -sid $null -account "LOCAL MACHINE" -notes "DLL search-order"))
            }
            if ($known.BootExecute) {
                $results.Add((Add-Result -src "MachineReg" -path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute" -name "BootExecute" -value $known.BootExecute -sid $null -account "LOCAL MACHINE" -notes "boot execute commands"))
            }
        }
    } catch {}

    
    try {
        $appInit = Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" -ErrorAction SilentlyContinue
        if ($appInit -and $appInit.AppInit_DLLs) {
            $results.Add((Add-Result -src "MachineReg" -path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" -name "AppInit_DLLs" -value $appInit.AppInit_DLLs -sid $null -account "LOCAL MACHINE" -notes "AppInit DLLs"))
        }
    } catch {}

    
    try {
        Get-ChildItem -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" -ErrorAction SilentlyContinue |
            ForEach-Object {
                $ifeoVals = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
                $ifeoVals.PSObject.Properties | Where-Object { $_.Name -in @("Debugger","GlobalFlag") } | ForEach-Object {
                    $results.Add((Add-Result -src "IFEO" -path $_.PSPath -name $_.Name -value $_.Value -sid $null -account "LOCAL MACHINE" -notes "IFEO hijack"))
                }
            }
    } catch {}

    
    try {
        
        $classRoots = @("HKLM:\SOFTWARE\Classes\CLSID", "HKCU:\Software\Classes\CLSID")
        foreach ($cr in $classRoots) {
            Get-ChildItem -LiteralPath $cr -ErrorAction SilentlyContinue | ForEach-Object {
                $inproc = Join-Path -Path $_.PSPath -ChildPath "InprocServer32"
                try {
                    $val = (Get-ItemProperty -LiteralPath $inproc -ErrorAction Stop)."(default)"
                    if ($val) {
                        $results.Add((Add-Result -src "COM_CLSID" -path $inproc -name "(Default)" -value $val -sid $null -account "LOCAL MACHINE/USER" -notes "COM InprocServer32"))
                    }
                } catch {}
            }
        }

        
        Get-ChildItem -LiteralPath "HKLM:\SOFTWARE\Classes\AppID" -ErrorAction SilentlyContinue | ForEach-Object {
            $vals = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
            $vals.PSObject.Properties | Where-Object { $_.Name -ne "PSPath" -and $_.Value } | ForEach-Object {
                $results.Add((Add-Result -src "COM_AppID" -path $_.PSPath -name $_.Name -value $_.Value -sid $null -account "LOCAL MACHINE" -notes "COM AppID entry"))
            }
        }
    } catch {}

    
    try {
        $pm = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors" -ErrorAction SilentlyContinue
        if ($pm) {
            Get-ChildItem -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors" -ErrorAction SilentlyContinue | ForEach-Object {
                $results.Add((Add-Result -src "PrintMonitor" -path $_.PSPath -name $_.PSChildName -value "" -sid $null -account "LOCAL MACHINE" -notes "print monitor (possible driver)"))
            }
        }
    } catch {}

    
    try {
        Get-ChildItem -LiteralPath "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components" -ErrorAction SilentlyContinue | ForEach-Object {
            $vals = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
            $results.Add((Add-Result -src "ActiveSetup" -path $_.PSPath -name "StubPath" -value $vals.StubPath -sid $null -account "LOCAL MACHINE" -notes "Active Setup installed component"))
        }
    } catch {}

    
    try {
        Get-ChildItem -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths" -ErrorAction SilentlyContinue | ForEach-Object {
            $vals = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
            $results.Add((Add-Result -src "AppPaths" -path $_.PSPath -name "(Default)" -value $vals."(default)" -sid $null -account "LOCAL MACHINE" -notes "App Path"))
        }
    } catch {}

    
    try {
        Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
            $svc = $_
            $results.Add((Add-Result -src "Service" -path "Service:$($svc.Name)" -name $svc.DisplayName -value $svc.PathName -sid $null -account "Service" -notes ("StartMode={0}; State={1}; ServiceType={2}" -f $svc.StartMode, $svc.State, $svc.ServiceType)))
        }
    } catch {}

    
    try {
        Get-ChildItem -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services" -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                $props = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction Stop
                if ($props.Type -eq 1 -or $props.Type -match "Kernel") {
                    $results.Add((Add-Result -src "Driver" -path $_.PSPath -name "ImagePath" -value $props.ImagePath -sid $null -account "LOCAL MACHINE" -notes "kernel driver"))
                } else {
                    
                    $results.Add((Add-Result -src "ServiceReg" -path $_.PSPath -name "ImagePath" -value $props.ImagePath -sid $null -account "LOCAL MACHINE" -notes ("Start={0}; Type={1}" -f $props.Start, $props.Type)))
                }
            } catch {}
        }
    } catch {}

    
    try {
        Get-ChildItem -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services" -ErrorAction SilentlyContinue | ForEach-Object {
            $paramsPath = Join-Path -Path $_.PSPath -ChildPath "Parameters"
            try {
                $params = Get-ItemProperty -LiteralPath $paramsPath -ErrorAction Stop
                $results.Add((Add-Result -src "ServiceParams" -path $paramsPath -name "(values)" -value ($params.PSObject.Properties | Where-Object { $_.Name -ne "PSPath" } | ForEach-Object { "$($_.Name)=$($_.Value)" } -join "; ") -sid $null -account "LOCAL MACHINE" -notes "service params"))
            } catch {}
        }
    } catch {}

    
    
    try {
        Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
            $actions = ($_.Actions | ForEach-Object { ($_.Execute) + " " + ($_.Arguments) }) -join "; "
            $results.Add((Add-Result -src "ScheduledTask" -path ($_.TaskName) -name ($_.TaskPath) -value $actions -sid $null -account "SYSTEM/ALL" -notes "registered scheduled task"))
        }
    } catch {}

    if ($IncludeScheduledTaskXml -and (Test-Path "$env:windir\System32\Tasks")) {
        try {
            Get-ChildItem -LiteralPath "$env:windir\System32\Tasks" -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
                try {
                    $xml = [xml](Get-Content -LiteralPath $_.FullName -ErrorAction Stop)
                    $actions = $xml.Task.Actions | Out-String
                    $results.Add((Add-Result -src "ScheduledTaskXML" -path $_.FullName -name $_.Name -value $actions -sid $null -account "SYSTEM/ALL" -notes "task XML content"))
                } catch {}
            }
        } catch {}
    }

    
    try {
        Get-WmiObject -Namespace root\subscription -Class __EventFilter -ErrorAction SilentlyContinue | ForEach-Object {
            $results.Add((Add-Result -src "WMI_EventFilter" -path $_.__PATH -name $_.Name -value $_.Query -sid $null -account "WMI" -notes "EventFilter"))
        }
        Get-WmiObject -Namespace root\subscription -Class __EventConsumer -ErrorAction SilentlyContinue | ForEach-Object {
            $results.Add((Add-Result -src "WMI_EventConsumer" -path $_.__PATH -name $_.Name -value ($_.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" } -join "; ") -sid $null -account "WMI" -notes "EventConsumer"))
        }
        Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding -ErrorAction SilentlyContinue | ForEach-Object {
            $results.Add((Add-Result -src "WMI_Binding" -path $_.__PATH -name $_.Name -value ($_.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" } -join "; ") -sid $null -account "WMI" -notes "Filter->Consumer binding"))
        }
    } catch {}

    
    
    try {
        $hkuRoots = Get-ChildItem -LiteralPath "HKU:" -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch "Classes$" } 
        foreach ($hku in $hkuRoots) {
            $sid = $hku.PSChildName
            
            if ($sid -match "_Classes$") { continue }
            $account = SidToAccount -sid $sid

            
            $userKeys = @(
                "HKU:\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "HKU:\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                "HKU:\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
                "HKU:\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                "HKU:\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
                "HKU:\$sid\Software\Classes\CLSID",  
                "HKU:\$sid\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" 
            )

            foreach ($uk in $userKeys) {
                try {
                    $vals = Get-ItemProperty -LiteralPath $uk -ErrorAction Stop
                    $vals.PSObject.Properties | Where-Object { $_.Name -ne "PSPath" -and $_.Value -ne $null } | ForEach-Object {
                        $results.Add((Add-Result -src "UserReg" -path $uk -name $_.Name -value $_.Value -sid $sid -account $account -notes "per-user ASEP"))
                    }
                } catch {}
            }

            
            try {
                $profilePath = (Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -ErrorAction Stop).ProfileImagePath
            } catch {
                
                if ($account) {
                    $username = $account.Split("\")[-1]
                    $profilePath = Join-Path -Path $env:SystemDrive -ChildPath "Users\$username"
                } else {
                    $profilePath = $null
                }
            }

            if ($profilePath -and (Test-Path $profilePath)) {
                $userStartup = Join-Path -Path $profilePath -ChildPath "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
                if (Test-Path $userStartup) {
                    Get-ChildItem -LiteralPath $userStartup -File -ErrorAction SilentlyContinue | ForEach-Object {
                        $results.Add((Add-Result -src "UserStartupFolder" -path $_.FullName -name $_.Name -value $_.FullName -sid $sid -account $account -notes "per-user Startup folder"))
                    }
                }
                
                $recents = Join-Path -Path $profilePath -ChildPath "AppData\Roaming\Microsoft\Windows\Recent"
                if (Test-Path $recents) {
                    $results.Add((Add-Result -src "UserRecentFolder" -path $recents -name "(exists)" -value "" -sid $sid -account $account -notes "Recent folder present"))
                }
            }
        }
    } catch {}

    
    $globalStart = @(
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"  
    )
    foreach ($g in $globalStart) {
        try {
            if (Test-Path $g) {
                Get-ChildItem -LiteralPath $g -File -ErrorAction SilentlyContinue | ForEach-Object {
                    $results.Add((Add-Result -src "GlobalStartupFolder" -path $_.FullName -name $_.Name -value $_.FullName -sid $null -account "ALL_USERS" -notes "Startup folder"))
                }
            }
        } catch {}
    }

    
    
    try {
        Get-ChildItem -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services" -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                $p = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction Stop
                foreach ($n in $p.PSObject.Properties) {
                    if ($n.Name -match "ScheduledTask|Trigger|TriggerData") {
                        $results.Add((Add-Result -src "ServiceScheduledTaskEntry" -path $_.PSPath -name $n.Name -value $n.Value -sid $null -account "SERVICE" -notes "service->task link"))
                    }
                }
            } catch {}
        }
    } catch {}

    
    try {
        $sa1 = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
        $sa2 = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"
        foreach ($sa in @($sa1,$sa2)) {
            try {
                $vals = Get-ItemProperty -LiteralPath $sa -ErrorAction Stop
                $vals.PSObject.Properties | Where-Object { $_.Name -ne "PSPath" } | ForEach-Object {
                    $results.Add((Add-Result -src "StartupApproved" -path $sa -name $_.Name -value $_.Value -sid $null -account "LOCAL MACHINE" -notes "StartupApproved entry"))
                }
            } catch {}
        }

        
    } catch {}

    
    
    try {
        $ssodl = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad"
        $vals = Get-ItemProperty -LiteralPath $ssodl -ErrorAction SilentlyContinue
        if ($vals) {
            $vals.PSObject.Properties | Where-Object { $_.Name -ne "PSPath" } | ForEach-Object {
                $results.Add((Add-Result -src "ShellServiceObjectDelayLoad" -path $ssodl -name $_.Name -value $_.Value -sid $null -account "LOCAL MACHINE" -notes "Explorer Shell autoload"))
            }
        }
    } catch {}

    
    try {
        $kd32 = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -ErrorAction SilentlyContinue
        if ($kd32.KnownDLLs32) {
            $results.Add((Add-Result -src "KnownDLLs32" -path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -name "KnownDLLs32" -value $kd32.KnownDLLs32 -sid $null -account "LOCAL MACHINE" -notes "KnownDLLs32"))
        }
    } catch {}

    
    $edrKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows Defender\",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
    )
    foreach ($ek in $edrKeys) {
        try {
            $vals = Get-ItemProperty -LiteralPath $ek -ErrorAction SilentlyContinue
            if ($vals) {
                $vals.PSObject.Properties | Where-Object { $_.Name -ne "PSPath" } | ForEach-Object {
                    $results.Add((Add-Result -src "EDR_AV" -path $ek -name $_.Name -value $_.Value -sid $null -account "LOCAL MACHINE" -notes "EDR/AV or related"))
                }
            }
        } catch {}
    }

    try {
        $commonAutomatic = "$env:APPDATA\Microsoft\Windows\Recent\AutomaticDestinations"
        if (Test-Path $commonAutomatic) {
            $results.Add((Add-Result -src "AutomaticDestinations" -path $commonAutomatic -name "(exists)" -value "" -sid $null -account "CURRENT_USER" -notes "jump lists / taskbar autoload artifacts"))
        }
    } catch {}

    
    return ,($results | Select-Object Timestamp, Source, Path, ItemName, ItemValue, SID, Account, Notes)
}
