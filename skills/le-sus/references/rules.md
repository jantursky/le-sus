# Rules

| Rule | Severity | Matches |
| --- | --- | --- |
| LS101 | high | Bidirectional control and Unicode tag characters |
| LS102 | medium | Zero-width and filler characters next to ASCII |
| LS103 | high in code and JSON, else medium | Content after 80 or more spaces or tabs |
| LS104 | medium | Content below 200 or more blank lines |
| LS105 | high, medium in prose | Download piped into a shell, encoded PowerShell |
| LS106 | high | Decoding combined with `eval`, `Function` or `exec` |
| LS107 | high | Many `_0x...` identifiers |
| LS108 | medium | Encoded blob of 800 or more characters in code |
| LS109 | low | Runtime code or command execution |
| LS110 | medium | NUL bytes in a text file |
| LS111 | medium | Compiled or executable file |
| LS201 | high | Literal credential in an npmrc file |
| LS202 | medium | Non-default package registry |
| LS203 | medium | Token or private key |
| LS301 | high or medium | Install lifecycle script in `package.json` |
| LS302 | high | Editor task that runs on folder open |
| LS303 | high or medium | Active git hook |
| LS304 | high | Git config entry that runs a command |
| LS305 | medium | Dev container lifecycle command |
| LS306 | medium | Build config requiring a package inside `try` |
| LS307 | low | `setup.py` |
| LS308 | medium | File that can start commands cannot be parsed |
| LS309 | high or low | husky git hook |
| LS310 | medium | `.envrc`, `.pnpmfile.cjs`, `binding.gyp`, `yarnPath` |
| LS311 | medium | Makefile that fetches or decodes |
| LS312 | medium | `pull_request_target` workflow |
| LS401 | medium | npm dependency from git, URL or path |
| LS402 | medium | Lockfile URL outside the public registry |
| LS410 | high | Online: package not on the public registry |
| LS411 | medium | Online: package younger than 30 days; its dependencies are checked too |
| LS412 | low | Online: published package has install scripts |
| LS501 | info | Agent instruction file |
| LS502 | high | Instruction file that overrides or hides things from the user |
| LS503 | high | Agent hooks |
| LS504 | medium | MCP server definition |
| LS505 | medium | Unreadable agent configuration |
| LS506 | medium | Skill or command file with inline shell execution |
| LS507 | high or medium | Agent setting that runs a command |
| LS508 | high | Agent API endpoint override |
| LS601 | medium | Automatic trigger pointing at a missing or unread file |

## Limits

Files over 2 MiB, nested archives, binaries, git history and dependency folders are not analyzed, except files that an automatic trigger names. Anything unread other than images, fonts and git history prevents a "no known indicators" verdict. A scan stops at 20,000 files or 200 MiB. Registry lookups cover npm only and stop at 300 packages.
