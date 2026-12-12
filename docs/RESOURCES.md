# Message tables and manifests without the Windows loader

`evtx::resource_library` (`include/evtx/pe.hpp`) reads message tables and
`WEVT_TEMPLATE` manifests straight from PE files. `message_catalog::use_resources`
makes message resolution use it instead of `LoadLibraryEx` + `FormatMessage`;
`evtxdump --portable` does the same on the command line (and is the default off
Windows).

Why: it works on any operating system; it reads the binaries of another
machine, through a path mapper, so evidence can be rendered with its own
provider texts; and it maps nothing as an image.

## What it has to reproduce

Matching `FormatMessage` byte for byte took more than parsing PE resources.
Each of these was found by a mismatch against the loader:

- **FormatMessage's own processing.** Even with `FORMAT_MESSAGE_IGNORE_INSERTS`,
  `%n` becomes CR LF, `%r` CR, `%t` a tab, `%b` a space, and `%0` ends the
  message; `%%`, `%.`, `%!` and inserts pass through, except that an insert's
  `!s!` spec is dropped (`%1!s!` gives `%1`) while every other spec stays; a bare
  CR or LF becomes CR LF. It fails on a trailing lone `%`, on a spec never
  closed, and whenever nothing comes out (an empty message, or one starting with
  `%0`). Worked out by feeding strings through `FORMAT_MESSAGE_FROM_STRING`.
- **MUI satellites.** Localised resources of `dir\x.dll` live in
  `dir\<locale>\x.dll.mui`, tried in UI-language order before the binary.
- **Language Experience Packs.** Windows 10 and later take a language's
  translations from its pack (`Program Files\WindowsApps\Microsoft.LanguageExperiencePack<locale>_…\Windows\System32\<locale>\x.dll.mui`)
  before the in-box satellite, even though `GetFileMUIPath` still names the
  in-box file. WindowsApps cannot be listed by a normal user; the package
  repository in the registry names each pack's root.
- **MUI checksums.** A satellite is only used when the two checksums in its RT
  `MUI` resource equal the binary's. A pack's satellite built for another
  revision of `LocationFramework.dll` shares the main checksum but not the
  service one, and its message ids are one apart from the binary's; Windows uses
  the in-box translation instead, and so does evtxlib.
- **SystemResources.** Some Windows binaries keep their language-neutral
  resources in `<Windows>\SystemResources\x.dll.mun`; that is where
  `crypt32.dll`'s manifest is, for one.
- **Bare names.** Many providers register a resource file as just
  `APHostRes.dll`; the loader finds it on the DLL search path, so evtxlib looks
  in `System32`, then the Windows directory.
- **System messages.** `FORMAT_MESSAGE_FROM_SYSTEM` reads kernelbase.dll's
  table and unwraps a facility-Win32 HRESULT first: `0x80070005` is error 5's
  text, not the table's own entry for `0x80070005`, and `0x80072EE1` has no
  text at all.

## Validation

`tests/pe_check.cpp`, over every binary the 1,123 providers on the test machine
register (870 message binaries, 724 resource binaries):

| | Compared | Identical to Windows |
|---|---|---|
| Messages, against `FormatMessageW(FROM_HMODULE \| IGNORE_INSERTS)` | 363,431 | 363,378, and the other 53 refused by both |
| System and NTSTATUS codes, against `FROM_SYSTEM` and ntdll | 9,460 | 9,460 |
| `WEVT_TEMPLATE` bytes, against `FindResourceW` | 715 | 715 |

End to end, `evtxdump --resolve --message` produces byte-identical output with
the loader and with `--portable` on all five sample logs (125 MB of JSON).
Speed with eight workers: equal on the smaller logs, about 15% slower on
System and Application, where the message tables are largest.

One binary differs in evtxlib's favour: the loader refuses to open
`Drivers\UMDF\UsbccidDriver.dll` as a data file; evtxlib reads its messages.

## Limits

The checks above cover the pt-BR + en-US machine they ran on; language
selection on other locales follows the same rules but has not been compared
against Windows there. ANSI message entries are read as Windows-1252.
