rule ZMFF_CONFICKER_PUBLIC_INDICATORS
{
  meta:
    author = "ZMFF"
    description = "Detects public Conficker worm indicators from Microsoft threat documentation"
    malware_type = "worm"
    family = "Conficker"
    family_label = "CONFICKER"
    reference = "https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Worm%3AWin32%2FConficker.C"

  strings:
    $a = "rundll32.exe" ascii wide nocase
    $b = "netsvcs" ascii wide nocase
    $c = "%ProgramFiles%\\Internet Explorer" ascii wide nocase
    $d = "%ProgramFiles%\\Movie Maker" ascii wide nocase
    $e = "\\\\.\\pipe\\System_" ascii wide nocase
    $f = "RECYCLER" ascii wide nocase
    $g = "netsh interface tcp set global autotuning=disabled" ascii wide nocase

  condition:
    uint16(0) == 0x5A4D and 3 of them
}
