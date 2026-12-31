# VHS Tape Configuration for MCPScan v1.3.0 Demo Recording
Output mcpscan_demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1200
Set Height 640
Set Padding 20
Set Theme "Catppuccin Mocha"
Set WindowBar Colorful
Set TypingSpeed 35ms

Sleep 800ms
Type "# Zero-flag shadow MCP, auth, and tool poisoning audit"
Enter
Sleep 600ms

Type "mcpscan"
Sleep 500ms
Enter
Sleep 5s

Type "mcpscan scan --local --format sarif | jq '.runs[0].results | length'"
Sleep 500ms
Enter
Sleep 4s
