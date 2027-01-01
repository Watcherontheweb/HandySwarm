# HandySwarm

This is the first thing I have ever built. I'm sure it's broken and full of bugs. I invite all criticism and bug fixes, and I will humbly seek to improve this product every day until it is perfected. If you'd like to help build it, contributions are welcome. Open an issue or a pull request on GitHub, or send a bug report from inside the app.

HandySwarm is a desktop app for running AI models on your own computers and letting them work together as a swarm. Your chats, models and files stay on your machines.

Version: **0.1.0-alpha**

## Key features

- **Manages your own equipment.** HandySwarm runs the computers you give it, from one PC to a whole house of them, as a single swarm.
- **Knows what runs best on your hardware.** It knows which models can run on each of your machines for any given task, and the best settings to run them with.
- **Calls up the right model automatically.** For each task it brings in the best available model from your swarm.
- **Always looking to improve.** It keeps looking for better models, and better ways to run the ones you already have.
- **Trains your models on your work.** Optional training makes your models better at the tasks you actually give them.
- **Cloud AI and web bots, at your discretion.** You can bring in API models and outside bots when you want them, and they act only within the permissions you set.
- **Safer by design.** Permissions sit outside the agents and the harness that runs them, so a model can't grant itself more access than you've approved.
- **The best AI tools under one roof,** in one convenient, easy-to-use package.

This is an early alpha: several of these are in their first version and will keep growing.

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
