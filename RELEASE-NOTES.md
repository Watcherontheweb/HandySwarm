# HandySwarm 0.1.0-alpha release notes

This is the first thing I have ever built. I'm sure it's broken and full of bugs. I invite all criticism and bug fixes, and I will humbly seek to improve this product every day until it is perfected. If you'd like to help build it, contributions are welcome. Open an issue or a pull request on GitHub, or send a bug report from inside the app.

This is the first alpha release of HandySwarm.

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

## Also in this release

- Desktop app and installers for Windows and Linux, with your settings kept across upgrades.
- Secure sign-in with a password or passkey, with a backup key created at first run.
- Swarm chat, plus Direct Messages with people and bots.
- Pairing of computers on your home network, with bigger jobs split across them.
- A Model Library that finds the models already on your computers (language and image models), recommends settings, and detects or installs engines.
- Task Routing, so you choose which model or bot handles each kind of task.
- Bots that use tools inside a sandbox, with approval cards before anything changes.
- Image generation from chat, plus starting and stopping ComfyUI and other image engines.
- Benchmarks of model speed and quality on your hardware.
- An optional Training Suite, which is off by default and can run when the computer is idle or on a schedule.
- Voice typing, with your choice of microphone and speakers.
- A cloud-first setup assistant, so you can start from a cloud AI and let it help set up the rest.
- An in-app bug report that doesn't need a GitHub account.

## Known limitations

- The Windows installer is not code-signed yet. If Windows shows "Windows protected your PC", click **More info**, then **Run anyway**.
- There is no automatic update yet. To upgrade, download and run the newer installer.
- Bolted-on agents in the Agent Dock run without a sandbox on Windows. The built-in chat bots use the sandbox.
- Some screens are not fully translated into every bundled language yet.

- Some Linux desktops, such as GNOME without a tray extension, do not display system tray icons. If you cannot see the HandySwarm tray icon, open HandySwarm again to bring its window back.
- Settings are still stored in a folder named `SkeinWorks` (in the per-user configuration folder), kept for compatibility with existing settings.

- When splitting a job, the planner can sometimes fall back to a simpler way of dividing the work.
- The second-opinion check is skipped when every computer runs the same kind of model.
- Image models have their own licences; some available models allow non-commercial use only. See NOTICE.

- The App Store is not included in this release; it is planned to return in V2.
- HandySwarm can change the number of lines only for model servers on the same computer that it runs itself. Other model servers show their current lines but must be changed where they are managed.
- Fast chat background jobs are text-only.
- When a background job returns only code, its summary shows the raw code.
- Bring your AI setup: LibreChat chat history isn't imported yet, and Msty is only detected.


- The new base boy character is used for idle, sleeping and greeting. Working, heavy, thinking, error and benchmark still use the earlier character art.
- Not yet fully tested: automatic training stopping when the user returns, detecting whether the computer is idle on Windows, and completing a successful guided setup for a model to see images.
- Bug reports sent from the app go to the HandySwarm bug report relay and are stored privately on the HandySwarm server. If the relay cannot be reached, the report is saved as a ZIP file on your computer, or offered as a download.
- Image attachments are not yet detected automatically by the lead model capability check.

## Roadmap

- **New characters and animation polish**: Redraw the characters and polish their animations.
- **Import your bots**: Bring in your existing bots from Grok Bot, Hermes and ChatGPT desktop.
- **SLOPCANNON**
- **Debug mode**
- **Build your own agent**
- **Workflow designer**
- **App Store (V2)**


See the [roadmap](ROADMAP.md). Loose plan, subject to change, no dates.

## Licence

Apache-2.0 + NOCLAUDE. See `LICENSE` and `NOTICE`.
