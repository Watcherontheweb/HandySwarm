# HandySwarm user guide (0.1.0-alpha)

## Install

### Windows

1. Download `HandySwarm-0.1.0-alpha-windows-x86_64-setup.exe`.
2. Double-click it. The installer is not code-signed yet, so Windows may show a blue **"Windows protected your PC"** screen. Click **More info**, then **Run anyway**.
3. Follow the steps. HandySwarm installs for your user account only, so no administrator password is needed. You can add a desktop shortcut and choose to start HandySwarm when you sign in.
4. On the last page, leave **Start HandySwarm** ticked and click **Finish**.

Windows 10 and 11 already include the Microsoft Edge WebView2 component that HandySwarm uses for its window.

### Linux

1. Download `HandySwarm-0.1.0-alpha-linux-x86_64-installer.sh`.
2. Open a terminal in the download folder and run:

   ```sh
   sh HandySwarm-0.1.0-alpha-linux-x86_64-installer.sh
   ```

3. Open **HandySwarm** from your applications menu, or run `~/.local/share/HandySwarm/HandySwarm`.

HandySwarm needs the GTK 3 and WebKitGTK 4.1 libraries, which come with normal desktop installs.

## First run

1. The first time HandySwarm opens, it sets up its own local engine. You do not need to type any settings.
2. **Create the owner account**: choose a username and a password. This account owns this HandySwarm.
3. **Backup key**: HandySwarm shows you backup words. Write them down and keep them somewhere safe. You will need them if you forget your password.
4. **Passkey** (optional): you can add a passkey to sign in and to approve actions with your fingerprint, face, PIN or security key. You can also do this later.
5. **Setup questions**: answer a few short questions, or choose **Do this later**.
6. **Models**: if no model is running yet, HandySwarm tells you. Open the **Models** page to download a model or connect a model server that is already running, such as llama.cpp or Ollama.

## Finding your way around

The first time you sign in, HandySwarm highlights one feature at a time. Click the highlighted spot to open it and continue, or choose **Skip tour**. You can choose **Restart the tour** in **Help** or **General Settings**.

- **Bot Control**: manage your bots and start a chat with one.
- **Workspaces**: switch between your workspaces or add a workspace. When adding one, enter a name and choose Family, Team/Work, Project, Personal or Blank/Other. Family, Team/Work and Project include a few rooms for that kind of workspace; Personal and Blank/Other start with none. Existing bots are added only if you tick the box.
- **Direct Messages**: just below **Workspaces**, this lists your one-on-one chats with people and bots. Choose **+ New direct message** to pick a person or a bot. Only the two participants can see the conversation, and the picker shows only contacts you are allowed to message.

## System tray

New installs on Windows and Linux open a normal window. Upgrades keep your existing choice.

In **General Settings** (the gear button on the left) in the desktop app:

- Turn on **Start hidden every time** to open HandySwarm in the system tray whenever it starts. This also turns on background mode, so closing the window keeps HandySwarm running in the tray. Turn the option off to show the window at startup again.
- Choose **Hide now** to hide the current window without changing how HandySwarm starts next time. The tray menu has the same action, **Hide to tray now**.

To bring the window back, click the HandySwarm tray icon (on some Linux desktops, use its menu), or open HandySwarm again. Some Linux desktops do not display tray icons unless a tray extension is installed. To start HandySwarm hidden for one launch only, without changing your saved setting, run `HandySwarm --headless` while background mode is on.

## Pairing another computer

1. Install HandySwarm on the other computer and make sure both computers can reach each other on your home network.
2. On this computer, choose **Add computer** (or **Pair**).
3. If the other computer is found on your network, pick it. Otherwise choose **Connect by local address & pairing code** and enter the other computer's local address.
4. Enter the 6-character pairing code shown on the other computer, then click **Confirm & Pair**.
5. After pairing, turn on work sharing and model sharing for that computer on its **Swarm** page before sending jobs there. Paired computers can then share models and split larger jobs between them.

## Chat bots and approvals

Chat bots can use tools, such as reading and writing files in their own folder and running commands. Commands run inside a sandbox, and actions that change things wait for your approval. When a bot needs a decision, it can show a card with choices to click, or you can type your own answer. Approving an action uses your passkey.

## Prompt intake

Before a bigger request goes to a bot or the swarm, a small fast local model reads it. If something important is unclear, it asks up to three questions with answers to click. It then rewrites your request as a short brief. Open the **Understood as…** panel to see that brief and choose **Edit and resend** or **Resend as written**.

To send a single message exactly as you wrote it, start it with `/raw`. In **General Settings**, under **Understanding your requests**, you can choose:

- **Auto**: HandySwarm uses this step for swarm jobs, bigger jobs and long messages.
- **Always**: use it for every message except short chit-chat.
- **Off**: turn this step off.

There you can also use the recommended model for your setup or choose another model and an optional adapter. Private training examples stay on this computer, and passwords and secrets are removed from them. Saving these examples is on by default for the owner and off by default for other users. You can change this setting and use **Delete my intake data**.

## Image generation

Open **Task Routing** and find **Image generation**. Download stable-diffusion.cpp and an image model, or connect an existing ComfyUI, AUTOMATIC1111/Forge or InvokeAI server.

In chat, ask a bot to make or draw a picture, for example "Draw a picture of a lighthouse at sunset." The picture appears in the chat. Choose **Fast** to use whichever image model can finish soonest, or **Best** to use the highest-quality image model even if it is busy.

Image servers and models are not included with HandySwarm and keep their own licences. Check the model licence before using the pictures commercially; see the recommended image models and the NOTICE file.

## Web Bots

Open Task Routing and go to Web Bots to add an outside bot or agent that can be reached at a secure web address (https). Use Add web bot, then Send test to check it. Edit and Delete are next to each saved bot.

- **Grok Bot:** copy the webhook URL and the secret from the routine panel in the Grok Bot app into Web address and Signing secret. HandySwarm sends JSON and signs it in the `X-Hub-Signature-256` header as `sha256=<hex>`, where the hex is the lowercase HMAC-SHA256 of the exact request body. The bot answers in the Grok Bot app.
- **Generic webhook:** use this for any other bot. You can set extra headers, choose no authentication, a bearer token or an HMAC signature, and edit the JSON body.

Start a chat message with @ and the bot's name or handle to send that message to the bot instead of a local model. Local bots can also ask to send a message to a web bot, and HandySwarm waits for your approval first. If a web bot answers right away, its answer appears in the chat. Each web bot accepts 30 messages per hour unless you change its limit.

## Permissions and Workflow
Open **Swarm**, then **Permissions**, to approve actions ahead of time. Select **New permission**, choose a bot, the allowed action, the files or command it covers, and how long it lasts. Confirm with your passkey. The bot can then do that action for your requests without asking again. Select **Revoke** next to a permission to stop it.

**Workflow**, just before **Team Board**, shows the safeguards and presets that protect bots from harmful instructions in messages and files. You can stop or resume protected work there.

## Upgrade

Download the newer installer and run it the same way as the first install. It installs over the old version and keeps your account, settings and data. If HandySwarm is running, the installer closes it first. If it cannot, it asks you to quit HandySwarm and try again.

## Uninstall

### Windows

Open **Settings**, go to **Apps**, find **HandySwarm** and choose **Uninstall**. You can also use **Uninstall HandySwarm** in the HandySwarm Start menu folder.

### Linux

Run:

```sh
sh ~/.local/share/HandySwarm/uninstall.sh
```

Uninstalling removes the program. Your account and data are kept, so reinstalling later brings them back.

## Choosing what answers for a bot

In **Bot Control**, open a bot's **Model** tab, or open the bot's settings. Use
the single **Answers with** dropdown to choose a local model, a model on a
paired computer, an API agent or a Web Bot. Type in the search box to find a
choice. **Bring your own agent** opens the existing Agent Dock custom agent
setup and the Custom OpenAI-compatible setup without leaving the page.

Open **Advanced** to answer different kinds of questions with different agents.
Each kind starts as **Same as above**. Choices saved for a bot override the
household settings on **Task Routing**. If the agent for a kind of question is
unavailable or busy, the bot's main choice answers instead. Save the settings to
keep these choices for that bot.

Only an administrator can choose a Web Bot or a custom agent from the Agent
Dock. Choosing a Web Bot here allows that bot to send such messages to it;
Web Bots are not used for children's messages. Prompts sent to a specific model,
paired computer, API agent or Web Bot are answered as plain chat. For a custom
HTTP agent, HandySwarm posts a chat completion to the agent's root address, or
to its API path prefix followed by **/chat/completions** when a prefix is set.
A custom script receives the same JSON on standard input and writes its reply
to standard output.

## Model server lines

Open Running Models, or the downloads tab of Models, to see each model server's lines. The bar shows how much context each line gets. Use the dropdown for a line to share it or reserve it for a bot or person.

To split a model server started by HandySwarm into a different number of lines, choose a preset or open Advanced. Confirm the change: a running server restarts only when it is idle. If it is busy, the change waits and can be canceled. Lines on one server are always equal; for one big plus small ones, run a second model server.
