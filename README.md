# HandySwarm

This is the first thing I have ever built. I'm sure it's broken and full of bugs. I invite all criticism and bug fixes, and I will humbly seek to improve this product every day until it is perfected. If you'd like to help build it, contributions are welcome. Open an issue or a pull request on GitHub, or send a bug report from inside the app.

HandySwarm is a desktop app for running AI models on your own computers and letting them work together as a swarm. Your chats, models and files stay on your machines.

Version: **0.1.0-alpha**

## Features

HandySwarm chats with local AI models and splits larger jobs across your paired computers.

- **Image generation**: ask a chat bot to make a picture, using an image server downloaded on request or an image server you connect. Choose fast or best quality.
- **Direct Messages**: one-on-one chats with people and bots, from the left-hand navigation bar.
- **Web Bots**: connect Grok Bot or other outside bots and send them messages through secure web addresses.
- **Prompt intake**: before a bigger request starts, a small local model can ask up to three quick questions and rewrite the request as a clear brief, which you can edit.

## Getting started

- **[User guide](docs/USER-GUIDE.md)**: install, first run, pairing computers, upgrading and uninstalling.
- **[Roadmap](ROADMAP.md)**: a loose plan for what comes next.
- **[Release notes](RELEASE-NOTES.md)**: what is in this version.
- **[Licence](LICENSE)** and **[third-party notices](NOTICE)**.

## Downloads

Installers are available from the **Releases** page of this repository.

| System | File |
|---|---|
| Windows 10/11 (64-bit) | `HandySwarm-0.1.0-alpha-windows-x86_64-setup.exe` |
| Linux (64-bit) | `HandySwarm-0.1.0-alpha-linux-x86_64-installer.sh` or `HandySwarm-0.1.0-alpha-linux-x86_64.tar.gz` |

The Windows installer is not code-signed yet, so Windows may show a blue "Windows protected your PC" screen. Click **More info**, then **Run anyway**.

## For developers

- Desktop app and installers: [`desktop/README.md`](desktop/README.md)
- Earlier design notes for the web screens and the Go server: [`docs/developer/README-gui-spike.md`](docs/developer/README-gui-spike.md)
- Other developer docs: [`docs/`](docs/)
