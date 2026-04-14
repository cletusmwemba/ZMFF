rule ZMFF_WANNACRY_PUBLIC_INDICATORS
{
  meta:
    author = "ZMFF"
    description = "Detects public WannaCry family indicators from open reporting"
    malware_type = "ransomware"
    family = "WannaCry"
    family_label = "WANNACRY"
    reference = "https://congkhainguyen.github.io/malware/triage/wannacry"

  strings:
    $a = "@WanaDecryptor@.exe" ascii wide nocase
    $b = "@Please_Read_Me@.txt" ascii wide nocase
    $c = "WanaCrypt0r" ascii wide nocase
    $d = "mssecsvc.exe" ascii wide nocase
    $e = "tasksche.exe" ascii wide nocase
    $f = ".wnry" ascii wide nocase

  condition:
    uint16(0) == 0x5A4D and 2 of ($a,$b,$c,$d,$e,$f)
}
