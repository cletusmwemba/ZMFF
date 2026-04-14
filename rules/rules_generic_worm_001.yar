rule ZMFF_GENERIC_WORM_PROPAGATION
{
  meta:
    author = "ZMFF"
    description = "Detects generic worm propagation indicators"
    malware_type = "worm"
    family = "Generic Worm"
    family_label = "GENERIC_WORM"
    reference = "https://github.com/Yara-Rules/rules"

  strings:
    $a = "autorun.inf" ascii wide nocase
    $b = "RECYCLER" ascii wide nocase
    $c = "ADMIN$" ascii wide nocase
    $d = "IPC$" ascii wide nocase
    $e = "net view" ascii wide nocase
    $f = "\\\\.\\pipe\\" ascii wide nocase

  condition:
    3 of them
}
