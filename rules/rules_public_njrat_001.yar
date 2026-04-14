rule ZMFF_NJRAT_PUBLIC_INDICATORS
{
  meta:
    author = "ZMFF"
    description = "Detects public NjRAT indicators derived from public defensive signatures"
    malware_type = "trojan"
    family = "NjRAT"
    family_label = "NJRAT"
    reference = "https://malpedia.caad.fkie.fraunhofer.de/details/win.njrat"

  strings:
    $a1 = "netsh firewall add allowedprogram " ascii wide
    $a2 = "SEE_MASK_NOZONECHECKS" ascii wide
    $b1 = "[TAP]" ascii wide
    $b2 = " & exit" ascii wide
    $c1 = "md.exe /k ping 0 & del " ascii wide
    $c2 = "cmd.exe /c ping 127.0.0.1 & del" ascii wide
    $c3 = "cmd.exe /c ping" ascii wide

  condition:
    uint16(0) == 0x5A4D and 1 of ($a*) and 1 of ($b*) and 1 of ($c*)
}
