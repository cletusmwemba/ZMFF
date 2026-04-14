rule ZMFF_GENERIC_PROCESS_INJECTION_LOADER
{
  meta:
    author = "ZMFF"
    description = "Detects common process-injection or loader tradecraft"
    malware_type = "trojan"
    family = "Generic Loader"
    family_label = "GENERIC_LOADER"
    reference = "https://github.com/Neo23x0/signature-base"

  strings:
    $a = "VirtualAlloc" ascii wide
    $b = "WriteProcessMemory" ascii wide
    $c = "CreateRemoteThread" ascii wide
    $d = "OpenProcess" ascii wide
    $e = "NtUnmapViewOfSection" ascii wide
    $f = "ZwUnmapViewOfSection" ascii wide

  condition:
    uint16(0) == 0x5A4D and 3 of them
}
