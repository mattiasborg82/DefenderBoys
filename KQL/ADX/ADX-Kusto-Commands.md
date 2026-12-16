# Azure Data Explorer (ADX) Kusto Commands

*Defender Boys*

## 1. Create and populate the indicator tables

Run each management command separately. Replace the angle-bracketed placeholders before ingesting.

### Known bad IP addresses

```kusto
.create table KnownBadIPs (
    IPAddress: string,
    Description: string
)
```

Add one IP address per line. You can ingest multiple entries in a single command.

```kusto
.ingest inline into table KnownBadIPs <|
<IPAddress1>,"Threat actor IP used for SSL VPN"
<IPAddress2>,"Threat actor IP used for SSL VPN"
```

### Threat actor hosting ranges

```kusto
.create table TAHosting (
    CIDR: string
)
```

```kusto
.ingest inline into table TAHosting <|
<CIDR>
```

### Accounts of interest

```kusto
.create table Accounts (
    SamAccountName: string,
    Description: string
)
```

```kusto
.ingest inline into table Accounts <|
<SamAccountName>,"<Description>"
```

## 2. Parse allowed firewall traffic

Extract fields from `FWTraffic` and append the results to `FWTrafficParsed`. Rerunning the command for the same time range appends those rows again.

```kusto
.set-or-append FWTrafficParsed <|
FWTraffic
| where data has ",Allow,"
| extend p = split(data, ",")
| project
    TimeGenerated = todatetime(p[0]),
    SrcIP = tostring(p[11]),
    DstIP = tostring(p[13]),
    DstPort = toint(p[14]),
    DstCountry = tostring(p[19]),
    Hostname = tostring(p[20]),
    BytesReceived = tolong(p[27]),
    BytesSent = tolong(p[28])
| where isnotnull(TimeGenerated)
| where TimeGenerated between (datetime(2026-03-01) .. datetime(2026-04-29))
| where isnotempty(SrcIP) and isnotempty(DstIP)
```

The sample time window ends at **00:00 UTC on April 29**. To include all of April 29, use `TimeGenerated >= datetime(2026-03-01) and TimeGenerated < datetime(2026-04-30)`.

## 3. Hunt for indicator matches

### Match known bad IP addresses

Replace `YourNetworkTable` with a table that has an `IPAddress` column.

```kusto
YourNetworkTable
| join kind=inner KnownBadIPs on IPAddress
```

### Match destination IPs against hosting ranges

```kusto
let HostingRanges = toscalar(TAHosting | summarize make_set(CIDR));
FWTrafficParsed
| where ipv4_is_in_any_range(DstIP, HostingRanges)
```
