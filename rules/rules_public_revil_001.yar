rule ZMFF_REVIL_PUBLIC_INDICATORS
{
  meta:
    author = "ZMFF"
    description = "Detects public REvil or Sodinokibi ransomware indicators from open reporting"
    malware_type = "ransomware"
    family = "REvil"
    family_label = "REVIL"
    reference = "https://www.intel471.com/blog/revil-ransomware-as-a-service-an-analysis-of-a-ransomware-affiliate-operation"

  strings:
    $a = "ServicesActive" ascii wide nocase
    $b = "expand 32-byte k" ascii wide nocase
    $c = "expand 16-byte k" ascii wide nocase
    $d = "ERR0R D0UBLE RUN!" ascii wide nocase
    $e = "vmcompute.exe" ascii wide nocase
    $f = "vmwp.exe" ascii wide nocase

  condition:
    uint16(0) == 0x5A4D and 3 of them
}
