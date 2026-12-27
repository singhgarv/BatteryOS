HELP_TEXT = """Available commands:
help
battery
status
power
power list
power show <profile>
power set <profile>
power auto
power auto apply (disabled in V0.2)
idle status
idle set <seconds>
idle off
idle profile
settings
settings power
settings power set <profile>
settings idle
settings battery
settings display (read-only)
settings display set <1-100> (disabled in V0.2)
settings display apply (disabled in V0.2)
settings network
apps
notes
notes add <text>
notes list
notes read <id>
notes delete <id>
time
date
sleep (disabled in V0.2)
shutdown (disabled in V0.2)
exit
quit
open browser [url]
open chrome [url]
browse <url>
thermal
thermal status
thermal tune (disabled in V0.2)
open settings
"""


def get_help_text() -> str:
    return HELP_TEXT.strip()
