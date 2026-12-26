# Read-only collector for I Leaked It. Prints one JSON snapshot to stdout.
# Uses Get-* cmdlets only: no writes, no network, no admin request, no user input.
# Single quotes only, so Windows command-line quoting stays simple.
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }

function Invoke-Safe {
    param([scriptblock]$Action)
    try {
        $items = & $Action
        if ($null -eq $items) { return @() }
        return @($items)
    } catch {
        return @()
    }
}

$computer = $null
try {
    $system = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $computer = [pscustomobject]@{
        name = [string]$system.Name
        domain = [string]$system.Domain
        partOfDomain = [bool]$system.PartOfDomain
    }
} catch {
    try {
        $computer = [pscustomobject]@{
            name = [string]$env:COMPUTERNAME
            domain = ''
            partOfDomain = $false
        }
    } catch {
        $computer = $null
    }
}

$adapters = @(Invoke-Safe {
    Get-NetAdapter -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
            name = [string]$_.Name
            description = [string]$_.InterfaceDescription
            status = [string]$_.Status
            ifIndex = [int]$_.ifIndex
        }
    }
})

$ipAddresses = @(Invoke-Safe {
    Get-NetIPAddress -ErrorAction Stop | Where-Object { [string]$_.AddressState -eq 'Preferred' } | ForEach-Object {
        [pscustomobject]@{
            interfaceAlias = [string]$_.InterfaceAlias
            interfaceIndex = [int]$_.InterfaceIndex
            address = [string]$_.IPAddress
            prefixLength = [int]$_.PrefixLength
        }
    }
})

# VPN connections through Windows remote access (IKEv2, L2TP, SSTP, PPTP) do
# not appear in Get-NetAdapter. Add each connected one that has a preferred
# address and is not loopback or a tunnel pseudo-interface.
$rasAdapters = @(Invoke-Safe {
    $known = @{}
    foreach ($adapter in $adapters) { $known[[int]$adapter.ifIndex] = $true }
    $addressed = @{}
    foreach ($entry in $ipAddresses) {
        if ([string]$entry.interfaceAlias -notmatch 'loopback|teredo|ip-https|6to4|isatap|pseudo') {
            $addressed[[int]$entry.interfaceIndex] = $true
        }
    }
    Get-NetIPInterface -ErrorAction Stop | Where-Object {
        [string]$_.ConnectionState -eq 'Connected' -and
        $addressed.ContainsKey([int]$_.InterfaceIndex) -and
        -not $known.ContainsKey([int]$_.InterfaceIndex)
    } | Sort-Object InterfaceIndex -Unique | ForEach-Object {
        [pscustomobject]@{
            name = [string]$_.InterfaceAlias
            description = 'Remote access VPN connection'
            status = 'Up'
            ifIndex = [int]$_.InterfaceIndex
            isVpn = $true
        }
    }
})
$adapters = @($adapters) + @($rasAdapters)

$defaultRoutes = @(Invoke-Safe {
    Get-NetRoute -ErrorAction Stop | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' -or $_.DestinationPrefix -eq '::/0' } | ForEach-Object {
        [pscustomobject]@{
            interfaceAlias = [string]$_.InterfaceAlias
            interfaceIndex = [int]$_.InterfaceIndex
            nextHop = [string]$_.NextHop
            destinationPrefix = [string]$_.DestinationPrefix
            routeMetric = [int]$_.RouteMetric
        }
    }
})

$dnsServers = @(Invoke-Safe {
    Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
            interfaceAlias = [string]$_.InterfaceAlias
            interfaceIndex = [int]$_.InterfaceIndex
            servers = @($_.ServerAddresses | ForEach-Object { [string]$_ })
        }
    }
})

$connectionProfiles = @(Invoke-Safe {
    Get-NetConnectionProfile -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
            interfaceAlias = [string]$_.InterfaceAlias
            interfaceIndex = [int]$_.InterfaceIndex
            name = [string]$_.Name
            networkCategory = [string]$_.NetworkCategory
        }
    }
})

$firewallProfiles = @(Invoke-Safe {
    Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
            name = [string]$_.Name
            enabled = $_.Enabled
            defaultInboundAction = $_.DefaultInboundAction
        }
    }
})

$tcpListeners = @(Invoke-Safe {
    Get-NetTCPConnection -State Listen -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
            address = [string]$_.LocalAddress
            port = [int]$_.LocalPort
            pid = [int]$_.OwningProcess
        }
    }
})

$wantedUdpPorts = @(137, 1900, 5353, 5355)
$udpEndpoints = @(Invoke-Safe {
    Get-NetUDPEndpoint -ErrorAction Stop | Where-Object { $wantedUdpPorts -contains [int]$_.LocalPort } | ForEach-Object {
        [pscustomobject]@{
            address = [string]$_.LocalAddress
            port = [int]$_.LocalPort
            pid = [int]$_.OwningProcess
        }
    }
})

$processes = @(Invoke-Safe {
    Get-Process -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
            pid = [int]$_.Id
            name = [string]$_.ProcessName
        }
    }
})

$snapshot = [pscustomobject]@{
    computer = $computer
    adapters = @($adapters)
    ipAddresses = @($ipAddresses)
    defaultRoutes = @($defaultRoutes)
    dnsServers = @($dnsServers)
    connectionProfiles = @($connectionProfiles)
    firewallProfiles = @($firewallProfiles)
    tcpListeners = @($tcpListeners)
    udpEndpoints = @($udpEndpoints)
    processes = @($processes)
}

$json = $snapshot | ConvertTo-Json -Depth 5 -Compress
[Console]::Out.WriteLine($json)
