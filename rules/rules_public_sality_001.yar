rule ZMFF_SALITY_PUBLIC_INDICATORS
{
  meta:
    author = "ZMFF"
    description = "Detects public Sality virus indicators from Microsoft threat documentation"
    malware_type = "virus"
    family = "Sality"
    family_label = "SALITY"
    reference = "https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Virus%3AWin32%2FSality.R"

  strings:
    $a = "vcmgcd32.dll" ascii wide nocase
    $b = "vcmgcd32.dl_" ascii wide nocase
    $c = "_kuku_joker_v3.09_" ascii wide nocase
    $d = "KUKU300a" ascii wide nocase
    $e = "KUKU301a" ascii wide nocase
    $f = "MCIDRV_VER" ascii wide nocase
    $g = "DEVICE=48920sivux27761" ascii wide nocase

  condition:
    uint16(0) == 0x5A4D and 2 of them
}
