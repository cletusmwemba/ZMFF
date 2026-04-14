rule ZMFF_LOCKBIT_PUBLIC_INDICATORS
{
  meta:
    author = "ZMFF"
    description = "Detects public LockBit family indicators from open reporting"
    malware_type = "ransomware"
    family = "LockBit"
    family_label = "LOCKBIT"
    reference = "https://rhisac.org/threat-intelligence/lockbit-3-0-builder-code-leak-technical-analysis/"

  strings:
    $a = "Restore-My-Files.txt" ascii wide nocase
    $b = "LockBit Black" ascii wide nocase
    $c = "LockBit" ascii wide nocase
    $d = ".lockbit" ascii wide nocase
    $e = "hltvwnet" ascii wide nocase

  condition:
    uint16(0) == 0x5A4D and 2 of ($a,$b,$c,$d,$e)
}
