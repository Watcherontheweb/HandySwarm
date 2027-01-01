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

## Everything in this release

- **Desktop app for Windows and Linux**, with the HandySwarm logo as the app and installer icon.
- **Easy installers**: a Windows setup program that installs for your user account only, and a Linux installer script. Both close a running HandySwarm before upgrading, and keep your settings and data.
- **First-run setup**: create the owner account, save your backup key, optionally add a passkey, and answer a few setup questions.
- **Sign-in** with a password or a passkey.
- **Chat with local AI models**, with a clear "model busy, waiting" message when a model is busy, and automatic use of an idle paired computer when one is available.
- **Pairing computers** on your home network, and splitting larger jobs across paired computers.
- **Chat bots that use tools**: reading and writing files in the bot's own folder, and running commands inside a sandbox, including git on Windows. Actions that change things ask for your approval.
- **Approval cards** and **choice cards**: bots can ask you a question with answers to click, and approving an action uses your passkey.
- **Benchmarks** to compare model speed and quality on your hardware.
- **Voice typing** with the built-in TinyASR engine or Whisper.
- **Prompt intake**: before bigger requests, a small fast local model asks up to three multiple-choice questions when needed and writes a clear brief. The **Understood as…** panel lets you edit it. Choose Auto, Always or Off, or start a message with /raw to skip this step.
- **Image generation** from chat: download stable-diffusion.cpp and an image model on request, or connect an existing ComfyUI, AUTOMATIC1111/Forge or InvokeAI server. HandySwarm asks whether to use fast or best quality for each image, unless you choose to always use one of them. A fast image can be redone in best quality.
- **Web Bots**: send messages to Grok Bot or other outside bots through secure webhooks, with approval required before a local bot sends them a message.

- **System tray**: new installs open a normal window. In **General Settings**, turn on **Start hidden every time** to start in the tray on every launch, or use **Hide now** to hide only the current window.
- **Direct Messages**: open **Direct Messages**, just below **Workspaces**, for one-on-one chats with people and bots.
- **First-time feature tour**: the first time you sign in, an interactive tour starts on **Overview**, goes through one screen at a time, and helps you use or set up a model on your computer. Restart it at any time from **Help** or **General Settings**.
- **Bot Control**: the left-hand button previously labelled **Bots** is now **Bot Control**.
- **Answers with**: choose a bot's answer source from one dropdown grouped into local models, paired computers, API agents and Web Bots. **Bring your own agent** opens the existing setup. **Advanced** opens Task Routing for that bot, where its choices can override the household settings.
- **Permissions** lets you create, review and revoke permissions that approve actions ahead of time.
- The Swarm section formerly called Guardrails is now **Workflow**, listed just before **Team Board**.

- **New workspaces**: choose Family, Team/Work, Project, Personal or Blank/Other. Only Family, Team/Work and Project start with rooms, and existing bots are added only if you choose to add them.
- **Let AI change settings for you**: ask a bot in chat to change HandySwarm settings, create a workspace or help set up a model server. You can follow up with replies like "the second one" or "yes do that". Changes wait for you to click **Confirm**, and many can be undone. Turn this feature on or off under **Permissions**.
- **Fast chat**: keeps chatting with you while big jobs run in the background. Hand off a big job, ask how it is going, or cancel it; the result appears in the same chat when it finishes.
- **Bring your AI setup**: a one-time first-run question, then scan and clone your existing AI apps, models, characters, agents and tools into HandySwarm, with undo.
- **Model server lines**: see how many requests a model server can answer at once and how much conversation space each line gets. Reserve a line for a bot or a person, or share it. For servers HandySwarm runs, you can choose a new equal split; the server restarts only after you confirm and once it is idle.
- **Find existing models or set up a new one**: scan your computer for running models and model servers, including servers on unusual ports and servers that need an API key, enter an address yourself, or download a recommended model and start a server. A test message checks that it answers.
- **Docked side panels**: Workspaces, Direct Messages and Tools open as a panel beside the left-hand navigation, moving the page over instead of covering it. HandySwarm remembers whether the panel is open for each person.
- **Task Routing**: choose how each kind of task is answered from one list, with **Everything else** as the default. The same list can override those choices for a single bot.
- **Getting started on Overview**: when no model is connected, Overview offers to scan this computer or set up a new model and server.
- **Refusal routing**: choose how HandySwarm handles requests that a model declines to answer.


## Added for this release

- **Training Suite options and automatic training**: choose where training data is stored, choose the anonymization level (including Off), and keep data until the storage limit is reached. Choose when training starts: when the computer is idle, at scheduled times and days (including overnight), or both. HandySwarm stops automatic training when you come back or the scheduled time ends. Training remains optional and off by default.
- **Bring your own voice service**: enter your own voice service key and use **Test voice** to try it.
- **Microphone and speaker choices**: choose your microphone and speakers, check the microphone level meter, and play a test sound.
- **Lead model capability check and guided setup**: before handing off a task, HandySwarm checks whether the chosen model can do what the task needs. If it can't, a message explains the problem. **Guided setup** shows what would change and runs only if you choose to run it. It backs up the settings, applies the fix, restarts and tests again, and restores the previous settings if the test fails.
- **Choose and control benchmark runs**: pick the tests and models before a benchmark starts. While it runs, see the current test, how many are done and the time elapsed. **Pause**, **Resume** and **Stop** control the run, and a stopped run keeps its partial results and can be resumed.
- **Benchmark fix**: benchmarks now send the model server's key when the server requires one.
- **Pre-launch fixes**: the default wake word is now "hey swarm". The empty-workspace message now points to **Workspaces** in the left bar, then **Add workspace**. The Training Suite "When to train" choices are laid out more clearly and can be translated. Missing translations were added for the bundled languages. On Overview, models that are idle, sleeping or greeting now use the new shared base boy character, with a small chest badge for the model's maker. Working, heavy, thinking, error and benchmark states still use the current character art.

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
