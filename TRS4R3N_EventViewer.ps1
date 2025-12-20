# Control for run as Administrator
if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
    Write-Host "Script Not Runnigng With Administrator authorization Restarting..."
    Start-Process powershell -ArgumentList "-File `"$PSCommandPath`"" -Verb RunAs
    exit
}
Write-Host "-----------------------------------"
Write-Host "| TRS4R3N    Event  Viewer        |"
Write-Host "-----------------------------------"
$kritikIDler = @(4625,4648,4672,4720,4722,4723,4724,4725,4726,4609,4657,4697,4700,4719,1102)

function ControlledEvent()
{
try
{if($controlsysmon)
 {
 $events = Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational"
    foreach($event in $events)
    {
     $eventID=$event.ID
     $timeCreated=$event.TimeCreated
     switch ($eventId) {
        # Event ID 1: Process Created
        1 {
            Write-Host "Process Created Event (ID: 1) | Time: $timeCreated"
            break
        }
        # Event ID 2: File Creation Time
        2 {
            Write-Host "File Creation Time Event (ID: 2) | Time: $timeCreated"
            break
        }
        # Event ID 3: Network Connection
        3 {
            Write-Host "Network Connection Event (ID: 3) | Time: $timeCreated"
            break
        }
        # Event ID 4: Sysmon Configuration Change
        4 {
            Write-Host "Sysmon Configuration Change Event (ID: 4) | Time: $timeCreated"
            break
        }
        # Event ID 5: Process Terminated
        5 {
            Write-Host "Process Terminated Event (ID: 5) | Time: $timeCreated"
            break
        }
        # Event ID 6: Driver Loaded
        6 {
            Write-Host "Driver Loaded Event (ID: 6) | Time: $timeCreated"
            break
        }
        # Event ID 7: Image Loaded
        7 {
            Write-Host "Image Loaded Event (ID: 7) | Time: $timeCreated"
            break
        }
        # Event ID 8: CreateRemoteThread
        8 {
            Write-Host "CreateRemoteThread Event (ID: 8) | Time: $timeCreated"
            break
        }
        # Event ID 9: Raw Access Read
        9 {
            Write-Host "Raw Access Read Event (ID: 9) | Time: $timeCreated"
            break
        }
        # Event ID 10: ProcessAccess
        10 {
            Write-Host "ProcessAccess Event (ID: 10) | Time: $timeCreated"
            break
        }
        # Event ID 11: FileCreate
        11 {
            Write-Host "FileCreate Event (ID: 11) | Time: $timeCreated"
            break
        }
        # Event ID 12: Registry Object
        12 {
            Write-Host "Registry Object Event (ID: 12) | Time: $timeCreated"
            break
        }
        # Event ID 13: DNS Query
        13 {
            Write-Host "DNS Query Event (ID: 13) | Time: $timeCreated"
            break
        }
        # Event ID 14: FileDelete
        14 {
            Write-Host "File Delete Event (ID: 14) | Time: $timeCreated"
            break
        }
        # Event ID 15: File System Change
        15 {
            Write-Host "File System Change Event (ID: 15) | Time: $timeCreated"
            break
        }
        # Event ID 16: Sysmon Event Processing
        16 {
            Write-Host "Sysmon Event Processing Event (ID: 16) | Time: $timeCreated"
            break
        }
        # Event ID 17: Device
        17 {
            Write-Host "Device Event (ID: 17) | Time: $timeCreated"
            break
        }
        # Event ID 18: File Delete Detected
        18 {
            Write-Host "File Delete Detected Event (ID: 18) | Time: $timeCreated"
            break
        }
        # Event ID 19: Process Died
        19 {
            Write-Host "Process Died Event (ID: 19) | Time: $timeCreated"
            break
        }
        # Event ID 20: Command Line
        20 {
            Write-Host "Command Line Event (ID: 20) | Time: $timeCreated"
            break
        }
        default {
            Write-Host "Unknown Event (ID: $eventId) | Time: $timeCreated"
            break
        }
    }
    }
 
 } #Else for if not installed Sysmon Get-WinEvent -LogName Security | Where-Object { $_.Id -eq 4625 }
 else #$kritikIDler = @(4625,4648,4672,4720,4722,4723,4724,4725,4726,4609,4657,4697,4700,4719,1102)
 {
  switch($kritikIDler)
  {
  4625
    {
    try
    {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 10 -ErrorAction SilentlyContinue
    foreach ($event in $events) {
    $xml = [xml]$event.ToXml()
    $user = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
    $ip   = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "IpAddress" }).'#text'
    $time = $event.TimeCreated
    Write-Host "Failed login User: $user | IP: $ip | Time: $time" #Next time change send mail here with first create .xml file
}
    }
    catch
    {
      Write-Host "4625 Event ID Not Found!"
    }
     
    }
    4648
    {
    try
    {
     $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4648} -MaxEvents 5 -ErrorAction SilentlyContinue
foreach ($event in $events) {
    $xml = [xml]$event.ToXml()
    $subjectUser = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
    $targetUser  = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
    $targetServer= ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "TargetServerName" }).'#text'
    $procName    = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "ProcessName" }).'#text'
    $ip          = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "IpAddress" }).'#text'
    Write-Host "Explicit credential logon attempt → User: $subjectUser → Target: $targetUser@$targetServer | Process: $procName | IP: $ip"
}   
    }
    catch
    {
    Write-Host "4648 Event ID Not Found!"
    }
 
    }
    4672
    {
    try
    {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4672} -MaxEvents 5 -ErrorAction SilentlyContinue
foreach ($event in $events) { 
    $xml = [xml]$event.ToXml()
    $user      = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
    $domain    = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectDomainName" }).'#text'
    $logonId   = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectLogonId" }).'#text'
    $privs     = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "PrivilegeList" }).'#text'
    $time      = $event.TimeCreated
    Write-Host "Special privileges assigned → User: $domain\$user | LogonId: $logonId | Privileges: $privs | Time: $time"
}
    }
    catch
    {
    Write-Host "4672 Event ID Not Found!"
    }
     

    }
    4720
    {
    try
    {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720} -MaxEvents 5 -ErrorAction SilentlyContinue
foreach ($event in $events) {
    $xml = [xml]$event.ToXml()
    $creator   = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
    $creatorDomain = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectDomainName" }).'#text'
    $newUser   = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
    $newDomain = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "TargetDomainName" }).'#text'
    $time      = $event.TimeCreated
    Write-Host "New account created → User: $newDomain\$newUser | Created by: $creatorDomain\$creator | Time: $time"
}
    }
    catch
    {
    Write-Host "4720 Event ID Not Found!"
    }
    }
    4723 {
    # Password Change Attempt
    try
    {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4723} -MaxEvents 5 -ErrorAction SilentlyContinue
    foreach ($event in $events) {
        $xml = [xml]$event.ToXml()
        $subjectUser = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
        $targetUser  = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
        Write-Host "Password change attempt → Target: $targetUser | Initiated by: $subjectUser"
    }
    }
    catch
    {
    Write-Host "4723 Event ID Not Found!"
    }
    
}

4724 {
    # Password Reset Attempt
    try
    {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4724} -MaxEvents 5 -ErrorAction SilentlyContinue
    foreach ($event in $events) {
        $xml = [xml]$event.ToXml()
        $subjectUser = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
        $targetUser  = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
        Write-Host "Password reset attempt → Target: $targetUser | Initiated by: $subjectUser"
    }
    }
    catch
    {
    Write-Host "4724 Event ID Not Found!"
    }
    
}

4725 {
    # User Account Disabled
    try
    {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4725} -MaxEvents 5 -ErrorAction SilentlyContinue
    foreach ($event in $events) {
        $xml = [xml]$event.ToXml()
        $subjectUser = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
        $targetUser  = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
        Write-Host "Account disabled → User: $targetUser | Disabled by: $subjectUser"
    }
    }
    catch
    {
    Write-Host "4725 Event ID Not Found!"
    }
    
}

4726 {
    # User Account Deleted
    try
    {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4726} -MaxEvents 5 -ErrorAction SilentlyContinue
    foreach ($event in $events) {
        $xml = [xml]$event.ToXml()
        $subjectUser = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
        $targetUser  = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
        Write-Host "Account deleted → User: $targetUser | Deleted by: $subjectUser"
    }
    }
    catch
    {
    Write-Host "4726 Event ID Not Found!"
    }
    
}

4609 {
    # Windows Shutdown
    try
    {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4609} -MaxEvents 5 -ErrorAction SilentlyContinue
    foreach ($event in $events) {
        $xml = [xml]$event.ToXml()
        $subjectUser = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
        Write-Host "System shutdown initiated → By: $subjectUser"
    }
    }
    catch
    {
    Write-Host "4609 Event ID Not Found!"
    }
    
}

4657 {
    # Registry Value Changed
    try
    {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4657} -MaxEvents 5 -ErrorAction SilentlyContinue
    foreach ($event in $events) {
        $xml = [xml]$event.ToXml()
        $subjectUser = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
        $objectName  = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "ObjectName" }).'#text'
        Write-Host "Registry modified → Path: $objectName | By: $subjectUser"
    }
    }
    catch
    {
    Write-Host "4657 Event ID Not Found!"
    }
    
}

4697 {
    # Service Installed
    try
    {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4697} -MaxEvents 5 -ErrorAction SilentlyContinue
    foreach ($event in $events) {
        $xml = [xml]$event.ToXml()
        $serviceName = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "ServiceName" }).'#text'
        $serviceFile = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "ServiceFileName" }).'#text'
        $subjectUser = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
        Write-Host "Service installed → Name: $serviceName | File: $serviceFile | By: $subjectUser"
    }
    }
    catch
    {
    Write-Host "4697 Event ID Not Found!"
    }
    
}

4700 {
    # Scheduled Task Created
    try
    {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4700} -MaxEvents 5 -ErrorAction SilentlyContinue
    foreach ($event in $events) {
        $xml = [xml]$event.ToXml()
        $taskName = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "TaskName" }).'#text'
        $subjectUser = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
        Write-Host "Scheduled task created → Task: $taskName | By: $subjectUser"
    }
    }
    catch
    {
    Write-Host "4700 Event ID Not Found!"
    }
    
}

4719 {
    # Audit Policy Changed
    try
    {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4719} -MaxEvents 5 -ErrorAction SilentlyContinue
    foreach ($event in $events) {
        $xml = [xml]$event.ToXml()
        $subjectUser = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
        Write-Host "Audit policy changed → By: $subjectUser"
    }
    }
    catch
    {
    Write-Host "4719 Event ID Not Found!"
    }
    
}

1102 {
    # Audit Log Cleared
    try
    {
     $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102} -MaxEvents 5 -ErrorAction SilentlyContinue
    foreach ($event in $events) {
        $xml = [xml]$event.ToXml()
        $subjectUser = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq "SubjectUserName" }).'#text'
        Write-Host "Security audit log cleared → By: $subjectUser"
    }
    }
    catch
    {
    Write-Host "1102 Event ID Not Found!"
    }
} 
  } #switch-case ended here
 }
}
catch [System.Net.WebException],[System.Exception]
{
    Write-Host "Other exception"
}
} #Function end here
function Get-CPUUsage {
    try {
        $threshold = 20  # CPU usage threshold in percentage
        $cpuwatch = (Get-Counter '\Processor(_Total)\% Processor Time').CounterSamples.CookedValue
        if ($cpuwatch -gt $threshold) {
            Write-Host "CPU Anomaly Detected! Total CPU Usage: %$([math]::Round($cpuwatch,2))"

            $topProcess = Get-CimInstance Win32_PerfFormattedData_PerfProc_Process |
                Where-Object { $_.Name -ne "Idle" -and $_.Name -ne "_Total" } |
                Sort-Object PercentProcessorTime -Descending |
                Select-Object -First 1

            if ($topProcess) {
                $topProcessName = $topProcess.Name
                $topProcessCPU = [math]::Round($topProcess.PercentProcessorTime, 2)
                $topProcessID = $topProcess.IDProcess
                $topProcessParentID = $topProcess.ParentProcessId
                $topProcessCommandLine = (Get-WmiObject Win32_Process -Filter "ProcessId = $topProcessID").CommandLine
                $proc = Get-Process -Id $topProcessID
                $topProcessMemory = [math]::Round($proc.WorkingSet64 / 1MB, 2)
                Write-Host "Top CPU process: $topProcessName %($topProcessCPU) PID: $topProcessID Parent PID: $topProcessParentID"
                Write-Host "Command Line: $topProcessCommandLine"
                Write-Host "CPU Memory Usage: $topProcessMemory MB"

                # Check for multiple instances
                $sameProcessInstances = Get-Process | Where-Object { $_.Name -eq $topProcessName }
                if ($sameProcessInstances.Count -gt 1) {
                    Write-Host "Warning: Multiple instances of $topProcessName detected! Total Instances: $($sameProcessInstances.Count)"
                    $sameProcessInstances | ForEach-Object {
                        Write-Host "PID: $($_.Id) - CPU Time: $([math]::Round($_.CPU, 2)) seconds"
                    }
                } else {
                    Write-Host "No duplication detected for $topProcessName."
                }
            }
        }
    } catch {
        Write-Host "Exception occurred: $($_.Exception.Message)"
    }
}
#Started RAM Usage
# Global RAM history array
$global:RamHistory = @()

function Get-RAMUsage {
    try {
        $totalRAM = (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1MB
        $ramInUsePercent = (Get-Counter '\Memory\% Committed Bytes In Use').CounterSamples.CookedValue
        $ramThresholdPercent = 80  # %80
        if ($ramInUsePercent -gt $ramThreshold) {
            Write-Host "RAM Anomaly Detected! Current RAM Usage: %$([math]::Round($ramInUsePercent, 2))"

            # RAM'i en çok kullanan process
            $topRamProcess = Get-Process | Sort-Object WorkingSet -Descending | Select-Object -First 1
            $ramUsageMB = [math]::Round($topRamProcess.WorkingSet / 1MB, 2)

            # Parent PID ve CommandLine
            $wmiProcess = Get-WmiObject Win32_Process -Filter "ProcessId=$($topRamProcess.Id)"
            $parentId = $wmiProcess.ParentProcessId
            $commandLine = $wmiProcess.CommandLine

            Write-Host "Top RAM Process: $($topRamProcess.Name) ($ramUsageMB MB) PID: $($topRamProcess.Id) Parent PID: $parentId"
            Write-Host "Command Line: $commandLine"

            # Aynı process'in birden fazla örneği var mı?
            $sameProcessInstances = Get-Process | Where-Object { $_.Name -eq $topRamProcess.Name }
            if ($sameProcessInstances.Count -gt 1) {
                Write-Host "Warning: Multiple instances detected! Total: $($sameProcessInstances.Count)"
                $sameProcessInstances | ForEach-Object {
                    Write-Host "PID: $($_.Id) - RAM: $([math]::Round($_.WorkingSet / 1MB, 2)) MB"
                }
            }

            # Time-series RAM logging
            $logEntry = [PSCustomObject]@{
                Time = Get-Date
                TopProcess = $topRamProcess.Name
                PID = $topRamProcess.Id
                RAM_MB = $ramUsageMB
                ParentPID = $parentId
                CommandLine = $commandLine
                InstanceCount = $sameProcessInstances.Count
            }
            $global:RamHistory += $logEntry

            # Suspicious memory growth detection (son 1 minute)
            if ($global:RamHistory.Count -ge 12) {  # 12 * 5 second = 1 minute
                $last = $global:RamHistory[-1].RAM_MB
                $prev = $global:RamHistory[-12].RAM_MB
                if ($last - $prev -gt 50) {  # >50MB up
                    Write-Host "Suspicious memory growth detected for $($topRamProcess.Name)!"
                }
            }

            # Save the log as JSON.
            $logFolder = "C:\Logs"
            $logFile   = Join-Path $logFolder "RamUsageLog.json"
            # Controling File
            if (-not (Test-Path $logFolder))
             {
                New-Item -ItemType Directory -Path $logFolder -Force | Out-Null
                Write-Host "Log klasörü oluşturuldu: $logFolder"
                $logEntry | ConvertTo-Json | Out-File $logFile -Append
             }
             else { $logEntry | ConvertTo-Json | Out-File $logFile -Append }
            # ASLR Control
            Check-ASLR
        }
    } catch {
        Write-Host "Exception occurred: $($_.Exception.Message)"
    }
}

# ASLR Control And Enabled
function Check-ASLR {
    $aslrStatus = bcdedit /enum {current} | Select-String "nx"

    if ($aslrStatus -match "NoExecute") {
        Write-Host "ASLR is already enabled."
    } else {
        Write-Host "ASLR is not enabled. Enabling..."
        Start-Process cmd.exe -ArgumentList "/c bcdedit /set {current} nx AlwaysOn" -NoNewWindow -Wait
        Write-Host "ASLR has been enabled. Please reboot your system for changes to take effect."
    }
}
#Started Network Function
function Get-NetworkAnomalies {
    try {
         # 1️⃣ Aktif fiziksel NIC
    $nic = Get-NetAdapter |
        Where-Object {
            $_.Status -eq "Up" -and
            $_.HardwareInterface -eq $true
        } |
        Select-Object -First 1

    if (-not $nic) {
        Write-Host "Aktif fiziksel NIC bulunamadı"
        return
    }

    # 2️⃣ Perf counter instance’ları al
    $instances = (Get-Counter '\Network Interface(*)\Bytes Received/sec').CounterSamples |
                 Select-Object -ExpandProperty InstanceName -Unique

    # 3️⃣ Sanal / loopback filtrele
    $instance = $instances | Where-Object {
        $_ -notmatch 'Loopback|isatap|Teredo|Bluetooth|Virtual|vEthernet'
    } | Select-Object -First 1

    if (-not $instance) {
        Write-Host "No suitable Network Interface counter found."
        Write-Host "Found instances:"
        $instances | ForEach-Object { Write-Host " - $_" }
        return
    }

    # 4️⃣ Counter
    Get-Counter "\Network Interface($instance)\Bytes Received/sec" | Out-Null
    Start-Sleep -Milliseconds 500

    # 5️⃣ For Measurement
    $counters = Get-Counter `
        "\Network Interface($instance)\Bytes Received/sec",
    "\Network Interface($instance)\Bytes Sent/sec" `
    -SampleInterval 1 `
    -MaxSamples 2

    $rx = ($counters.CounterSamples |
       Where-Object { $_.Path -like "*Received*" } |
       Measure-Object -Property CookedValue -Maximum).Maximum

    $tx = ($counters.CounterSamples |
       Where-Object { $_.Path -like "*Sent*" } |
       Measure-Object -Property CookedValue -Maximum).Maximum


    # 6️⃣ Mbps (Task Manager birebir)
    $downloadMbps = [math]::Round(($rx * 8) / 1e6, 2)
$uploadMbps   = [math]::Round(($tx * 8) / 1e6, 2)


    # 7️⃣ Link speed
    $speedValue = [double]($nic.LinkSpeed -replace '[^0-9\.]', '')
    $unit = ($nic.LinkSpeed -replace '[0-9\.\s]', '').ToLower()

    switch ($unit) {
        "gbps" { $linkBits = $speedValue * 1Gb }
        "mbps" { $linkBits = $speedValue * 1Mb }
        default { $linkBits = 1Gb }
    }

    $usage = [math]::Round((($rx + $tx) * 8 / $linkBits) * 100, 2)

    # 8️⃣ Output
    Write-Host "Adapter:  $($nic.Name)"
    Write-Host "Counter:  $instance"
    Write-Host "Download: $downloadMbps Mbps"
    Write-Host "Upload:   $uploadMbps Mbps"
    Write-Host "Usage:    %$usage"
    Write-Host "-----------------------------"
            # 10) DDoS Tespiti
            $threshold = 1000
            $connections = Get-NetTCPConnection
            $groupedConnections = $connections | Group-Object -Property RemoteAddress | Where-Object { $_.Count -gt $threshold }
            if ($groupedConnections) {
                Write-Host "DDoS Detection: IP addresses with excessive connections were detected."
                $groupedConnections | ForEach-Object {
                    Write-Host "IP: $($_.Name) Number Of Connections: $($_.Count)"
                }
            }

            # 11) Cryptojacking Tespiti
            $thresholdCpuUsage = 80
            $highCpuProcesses = Get-Process | Where-Object { $_.CPU -gt $thresholdCpuUsage }
            if ($highCpuProcesses) {
                Write-Host "Cryptojacking Detection: High CPU usage detected."
                $highCpuProcesses | ForEach-Object {
                    Write-Host "Process: $($_.Name) - CPU Usage: $($_.CPU) second"
                }
            }

            # 12) ARP Spoofing Tespiti
            $arpTable = Get-NetNeighbor
            $duplicateEntries = $arpTable | Group-Object -Property IPAddress | Where-Object { $_.Count -gt 1 }
            if ($duplicateEntries) {
                Write-Host "ARP Spoofing Detection: Multiple MAC addresses were detected for the same IP address."
                $duplicateEntries | ForEach-Object {
                    Write-Host "IP: $($_.Name) - MAC Addresses: $($_.Group | Select-Object -ExpandProperty LinkLayerAddress)"
                }
            }

    } catch {
        Write-Host "Exception: $($_.Exception.GetType().FullName) - $($_.Exception.Message)"
    }
}


# Global state (Examples for disc writes)
if (-not $global:PrevDiskWrites) {
    $global:PrevDiskWrites = @{}
}



function Get-DiskUsage {

    Write-Host "------ DISK MONITOR ------" -ForegroundColor Cyan

    # 1️⃣ Disk Activity Time & Queue
    $diskPerf = Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk |
        Where-Object { $_.Name -ne "_Total" }

    foreach ($disk in $diskPerf) {
        $usage = [int]$disk.PercentDiskTime
        $queue = [int]$disk.CurrentDiskQueueLength

        # Yüzdeyi 100 ile sınırlayalım, daha yüksek değerleri engelleyelim
        $usage = if ($usage -gt 100) { 100 } else { $usage }

        Write-Host "Disk: $($disk.Name) | Activity: %$usage | Queue: $queue"

        # Disk-level anomaly (Saturation detection)
        if ($usage -gt 80 -and $queue -gt 2) {
            Write-Host "DISK SATURATION DETECTED" -ForegroundColor Red
        }
    }

    # 2️⃣ Process bazlı disk write (Disk'i en çok kullanan uygulama)
    $procIO = Get-CimInstance Win32_PerfFormattedData_PerfProc_Process |
        Where-Object {
            $_.Name -notin @("Idle", "_Total") -and $_.IOWriteBytesPerSec -gt 10KB
        }

    $maxWriteProcess = $null
    $maxWriteRate = 0

    foreach ($p in $procIO) {

        $process_id = $p.IDProcess
        $writeMBps = [math]::Round($p.IOWriteBytesPerSec / 1MB, 2)

        # Disk kullanımına göre en yüksek yazma hızını bulan işlem
        if ($writeMBps -gt $maxWriteRate) {
            $maxWriteRate = $writeMBps
            $maxWriteProcess = $p
        }

        # Önceki değer
        $prev = $global:PrevDiskWrites[$process_id]
        $delta = if ($prev -ne $null) { $writeMBps - $prev } else { 0 }

        $global:PrevDiskWrites[$process_id] = $writeMBps

        # 3️⃣ Heuristic scoring
        $score = 0
        if ($writeMBps -gt 10)  { $score += 20 }
        if ($writeMBps -gt 50)  { $score += 40 }
        if ($writeMBps -gt 100) { $score += 30 }
        if ($delta -gt 20)      { $score += 20 }

        # 4️⃣ Alarm
        if ($score -ge 50) {
            $proc = Get-Process -Id $process_id -ErrorAction SilentlyContinue
            $path = $proc.Path

            Write-Host "DISK ANOMALY DETECTED" -ForegroundColor Red
            Write-Host "Process: $($p.Name) | PID: $process_id"
            Write-Host "Write: $writeMBps MB/s | Spike: $delta MB/s"
            Write-Host "Path: $path"
        }
    }

    # 5️⃣ En çok disk kullanan uygulama
    if ($maxWriteProcess) {
        Write-Host "MAX DISK WRITE PROCESS" -ForegroundColor Yellow
        Write-Host "Process: $($maxWriteProcess.Name) | PID: $($maxWriteProcess.IDProcess)"
        Write-Host "Max Write Rate: $($maxWriteRate) MB/s"
        Write-Host "Path: $($maxWriteProcess.Path)"
    }
}


$controlsysmon=Get-Service -Name Sysmon* -ErrorAction SilentlyContinue
if ($controlsysmon) {
    Write-Host "Sysmon sistemde kurulu."
} else {
    Write-Host "Sysmon Not Find"
    $log = New-Object System.Diagnostics.EventLog("Security")
}
while($true)
{
ControlledEvent
Get-CPUUsage
Get-RAMUsage
Get-NetworkAnomalies
Get-DiskUsage | Format-Table -AutoSize
Start-Sleep 1
}
#now Control CPU,RAM and network