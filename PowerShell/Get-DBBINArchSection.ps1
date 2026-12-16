Function Get-DBBINArchSection{
     [CmdletBinding()]
     param(
         [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName, ValueFromPipeline)]
         [string[]]$Path
     )

     
$path = "$Path"
$fs = [System.IO.File]::OpenRead($path)
$br = New-Object System.IO.BinaryReader($fs)

$fs.Seek(0x3C, [System.IO.SeekOrigin]::Begin) | Out-Null
$peOffset = $br.ReadUInt32()

$fs.Seek($peOffset + 4, [System.IO.SeekOrigin]::Begin) | Out-Null
$machine = $br.ReadUInt16()
$sections = $br.ReadUInt16()
$fs.Seek(12, [System.IO.SeekOrigin]::Current) | Out-Null
$optSize = $br.ReadUInt16()
$chars = $br.ReadUInt16()

$sectionOffset = $peOffset + 24 + $optSize
$fs.Seek($sectionOffset, [System.IO.SeekOrigin]::Begin) | Out-Null

"Machine: 0x{0:X4}" -f $machine
"Sections: $sections"
"Characteristics: 0x{0:X4}" -f $chars
""

for ($i = 0; $i -lt $sections; $i++) {
    $nameBytes = $br.ReadBytes(8)
    $name = ([Text.Encoding]::ASCII.GetString($nameBytes)).Trim([char]0)
    $virtualSize = $br.ReadUInt32()
    $virtualAddress = $br.ReadUInt32()
    $rawSize = $br.ReadUInt32()
    $rawPtr = $br.ReadUInt32()
    $fs.Seek(16, [System.IO.SeekOrigin]::Current) | Out-Null
    $secChars = $br.ReadUInt32()

    "{0,-8} VA=0x{1:X8} VSZ=0x{2:X8} RAW=0x{3:X8} PTR=0x{4:X8} CHR=0x{5:X8}" -f `
        $name,$virtualAddress,$virtualSize,$rawSize,$rawPtr,$secChars
}

$fs.Close()
}
