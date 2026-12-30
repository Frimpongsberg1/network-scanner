Python Network Scanner

A command-line tool for Windows that inspects your computer's network setup, measures connection quality and keeps a history of the results.

Features
System, adapter, gateway, DNS and ARP cache information
IPv4 subnet calculator
Check of common TCP ports (22, 25, 53, 80, 443) on your own computer only
Latency, jitter, packet loss and availability for your router and an internet host
Plain-language diagnosis of where a slowdown appears to be
Grade from A to F for the current session
CSV reports, latency history and an HTML dashboard
Requirements
Windows with English-language command output
Python 3 (tested with 3.12)
No third-party packages
Usage
python network_scanner.py
python network_scanner.py --duration 300 --no-prompt
Option	Meaning	Default
--duration	Continuous monitoring time in seconds	60
--interval	Pause between monitoring cycles in seconds	5
--host	Internet host used for tests	google.com
--no-prompt	Skip the DNS question and subnet calculator	off

Reports are saved in the folder you run the script from. Open network_dashboard.html in a browser to view the dashboard.

## Window interface

Keep both Python files in the same folder, then run:

```
python scanner_gui.py
```
How the grade works

Each session starts at 100 points.

Condition	Points lost
Router latency above 50 ms / 100 ms	10 / 25
Internet latency above 150 / 250 / 500 ms	5 / 15 / 25
Availability below 98% / 90% (per target)	10 / 25
Any packet loss / 50% or more (per target)	10 / 20

A: 90 and above, B: 80, C: 70, D: 60, F: below 60.

If the router never answers ping but the internet host does, the router is left out of the grade.

Limitations
Results come from small samples, so treat them as indicators rather than proof of a fault.
Jitter is measured from checks several seconds apart and won't match call-quality tools.
Some networks block or delay ping, which can look like loss or slowness.
History from different networks is currently combined.
Privacy

Reports contain your computer name and local network details. Don't publish them.

Lessons from testing
Windows can count "Destination host unreachable" as a received packet.
With IPv6, the IPv4 gateway may appear on the line after the "Default Gateway" label.
Changing CSV columns requires care so that older history is not misaligned.
Planned
Record the Wi-Fi network name and separate history by network
