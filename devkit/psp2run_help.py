"""Map the two stock psp2run option inventories to the Linux launcher."""

import argparse


HELP_ALIASES = ('/?', '/help', '/h')
MODES = ('all', 'full', 'compatibility')

COMPATIBILITY = (
    ("/?, /h", "Show both inventories. The legacy parser also treats /help as /h."),
    ("/t<hwid>", "Start with --target KIT --legacy-target to select by name or hardware ID "
                 "using the legacy order."),
    ("/r", "Use --reboot with a leading --target."),
    ("/k", "Use --force-connect with a leading --target."),
    ("/f<path>", "Use --fsroot DIRECTORY."),
    ("/c", "Use --keys with a terminal and a host that serves TTYP0 input."),
    ("/w", "Wait for process exit with a foreground launch, the Linux default."),
    ("/y<secs>", "Use --timeout SECONDS from the start of Linux launch observation."),
    ("/z<secs>", "Use --last-event-timeout SECONDS while observing the launch."),
    ("/d", "Use a scoped --target launch. A verified legacy SOCK may be borrowed and left open."),
    ("/da", "Use --disconnect-after. For a borrowed socket, start the registered host with --allow-control-release."),
    ("/nd", "Use a caller-owned SOCKET to keep the host connected."),
    ("/p", "Use --console stdonly."),
    ("/e<text>", "Use --exit-on-text TEXT. A match stops observation."),
    ("/i<file>", "Stock requires /c with /i. Use --input FILE or --input - for stdin "
                 "with a Linux host that serves TTYP0 input."),
)

COMPATIBILITY_HIDDEN = (
    ("/a<text>", "Stock stores the value but its console callback uses /e to match output."),
    ("/rNUMBER", "Stock validates and discards the number. Use --reboot for the same effect."),
    ("/nr", "Use --no-reboot with a leading --target."),
    ("/q", "Stock accepts this as a no-op. Omit it."),
)

FULL = (
    ("/?, /help", "Show both inventories."),
    ("/t:NAME, /target:NAME", "Start with --target KIT. Use --target= for the registered default."),
    ("/elf SELF [ARGS...]", "Pass SELF and its arguments after all Linux runner options. "
                           "Use --host-path for a local executable inside the served host0 root."),
    ("/device:host0|sd0|raw", "Use --device host0, --device sd0, or --device raw. "
                             "SD0 needs a native test with mounted media."),
    ("/r, /reboot", "Use --reboot with a leading --target."),
    ("/forceConnect", "Use --force-connect with a leading --target."),
    ("/fsroot DIRECTORY", "Use --fsroot DIRECTORY."),
    ("/c[:MODE], /console[:MODE]", "Use --console user for omitted MODE, or --console process, "
                                 "--console stdonly, or --console all."),
    ("/log:FILE", "Stock requires /console. Use --log FILE with any Linux console display mode."),
    ("/logFormat:csv|xml", "Use --log-format csv or --log-format xml with --log."),
    ("/ttyFormat:text|csv|xml", "Use --tty-format text, --tty-format csv, or --tty-format xml. "
                               "Add --no-progress to suppress managed startup messages."),
    ("/spawn", "Use --spawn with a caller-owned SOCKET so host0 stays served. "
               "Observation timeouts require a waiting run."),
    ("/y:SECS, /timeout:SECS", "Use --timeout SECONDS from the start of Linux launch observation."),
    ("/z:SECS, /lastEventTimeout:SECS", "Use --last-event-timeout SECONDS while observing the launch."),
    ("/kill", "Use --debug --kill. Termination requires a native stop of this launch's verified PID."),
    ("/e:TEXT, /exitOnText:TEXT", "Use --exit-on-text TEXT. Repeat for more matches."),
    ("/i[:FILE], /input[:FILE]", "Use --input FILE or --input - for stdin. "
                                "Linux requires a TTYP0 input route."),
    ("/debug", "Use --debug. Add --stop-report JSON to record the stopped thread's registers when available."),
    ("/noprogress", "Use --no-progress for managed connection and reboot messages."),
    ("/workingDirectory:DIR", "Use --working-directory DEVICE:/PATH."),
    ("/mappingFile:FILE", "Use --mapping-file FILE with a native .psp2path path."),
)

FULL_HIDDEN = (
    ("/prx:FILE", "Use --prx DEVICE_PATH. Repeat to load all PRXs and then start them in order "
                  "before the title's main thread runs."),
    ("/suspended", "Use --suspended with a caller-owned SOCKET for a native create-only launch."),
)


def option_inventory(mode):
    lines = [
        "psp2run options and their Linux equivalents",
        "",
        "Launch with the Linux flags shown below.",
        "Stock selects the full parser with an exact /elf, -elf or --elf argument, "
        "ignoring case. An accepted help request prints both stock inventories.",
        "Use --sdk-help full or --sdk-help compatibility to show one inventory.",
        "A scoped Linux launch cleans up its own process when observation ends early. "
        "A borrowed SOCKET leaves the caller's host connected by default.",
    ]
    for name, rows, hidden, notes in (
        ("compatibility", COMPATIBILITY, COMPATIBILITY_HIDDEN,
         "Start with --psp2run-compat to translate supported stock argv. "
         "The executable ends option parsing. Compatibility mode returns after LOADP unless "
         "/w, /p, /c or a timeout enables waiting."),
        ("full", FULL, FULL_HIDDEN,
         "Stock /console:process and /console:stdonly require /debug. "
         "Linux can observe these console streams without taking DBGP."),
    ):
        if mode not in ('all', name):
            continue
        lines.extend(("", f"psp2run {name} mode", notes))
        for option, mapping in rows:
            lines.extend((f"  {option}", f"    {mapping}"))
        lines.append("  Parsed by the stock binary and omitted from its printed help")
        for option, mapping in hidden:
            lines.extend((f"  {option}", f"    {mapping}"))
    return '\n'.join(lines)


class SdkHelp(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        print(option_inventory(values))
        parser.exit()
