rule ZMFF_GENERIC_UPX_PACKER
{
  meta:
    author = "ZMFF"
    description = "Detects common UPX packer indicators"
    malware_type = "trojan"
    family = "Generic Packer"
    family_label = "GENERIC_PACKER"
    reference = "https://github.com/Neo23x0/signature-base"

  strings:
    $a = "UPX!" ascii wide
    $b = "UPX0" ascii wide
    $c = "UPX1" ascii wide
    $d = "This file is packed with the UPX executable packer" ascii wide

  condition:
    uint16(0) == 0x5A4D and 2 of them
}
