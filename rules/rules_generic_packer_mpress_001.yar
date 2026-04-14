rule ZMFF_GENERIC_MPRESS_OR_ASPACK
{
  meta:
    author = "ZMFF"
    description = "Detects common MPRESS and ASPack packer indicators"
    malware_type = "trojan"
    family = "Generic Packer"
    family_label = "GENERIC_PACKER"
    reference = "https://github.com/Yara-Rules/rules"

  strings:
    $a = "MPRESS1" ascii wide
    $b = "MPRESS2" ascii wide
    $c = ".aspack" ascii wide
    $d = "ASPack" ascii wide nocase

  condition:
    uint16(0) == 0x5A4D and 2 of them
}
