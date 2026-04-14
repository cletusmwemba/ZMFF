rule ZMFF_GENERIC_FILE_INFECTOR
{
  meta:
    author = "ZMFF"
    description = "Detects common file-infector tradecraft APIs"
    malware_type = "virus"
    family = "Generic File Infector"
    family_label = "GENERIC_FILE_INFECTOR"
    reference = "https://github.com/Neo23x0/signature-base"

  strings:
    $a = "FindFirstFileA" ascii wide
    $b = "FindNextFileA" ascii wide
    $c = "CreateFileA" ascii wide
    $d = "SetFilePointer" ascii wide
    $e = "WriteFile" ascii wide
    $f = "SetFileAttributesA" ascii wide

  condition:
    uint16(0) == 0x5A4D and 4 of them
}
