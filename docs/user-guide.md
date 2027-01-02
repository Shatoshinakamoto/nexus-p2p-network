# P2P-AI user guide: a screenshot tour

**Added 2026-11-17.** A friendly, picture-by-picture walk through the two apps most people use: the **P2P-AI desktop
app** (lend your computer, or run your own gateway) and the **P2P-AI website** (chat with the network, manage keys,
and run it as an admin). For the step-by-step install and setup, see [tutorial.md](../tutorial.md); for every Docker
setup, see [dockers.md](../dockers.md).

> **About these pictures.** Every screenshot was taken from the real app interface, filled with sample data (made-up
> computers such as `blue-falcon`, sample models and example addresses), so you can see what each page shows without a
> running network. Your own screens show your own computers, models and numbers. The scripts that take them are listed
> at the end, so the pictures can be retaken after any change.

## Contents

- [Part 1. The desktop app](#part-1-the-desktop-app)
  - [1.1 What it is](#11-what-it-is)
  - [1.2 Pick what this computer does](#12-pick-what-this-computer-does)
  - [1.3 Setup: the first page you use](#13-setup-the-first-page-you-use)
  - [1.4 Home](#14-home)
  - [1.5 Node pages: lending your computer](#15-node-pages-lending-your-computer)
  - [1.6 Gateway pages: running your own network](#16-gateway-pages-running-your-own-network)
  - [1.7 Account: sign in with a P2P-AI account](#17-account-sign-in-with-a-p2p-ai-account)
  - [1.8 Settings, light and dark](#18-settings-light-and-dark)
- [Part 2. The website](#part-2-the-website)
  - [2.1 Welcome and sign-in](#21-welcome-and-sign-in)
  - [2.2 Chat](#22-chat)
  - [2.3 Getting started, projects, keys and usage](#23-getting-started-projects-keys-and-usage)
  - [2.4 Join the network and support it](#24-join-the-network-and-support-it)
  - [2.5 Account security](#25-account-security)
  - [2.6 Admin pages](#26-admin-pages)
- [Part 3. How it keeps you safe](#part-3-how-it-keeps-you-safe)
- [Part 4. Retaking the screenshots](#part-4-retaking-the-screenshots)

---

## Part 1. The desktop app

### 1.1 What it is

The desktop app (`P2P-AI-Desktop/`, Windows and Linux) is one window that replaces the setup commands. It sets up the
all-in-one Docker setup in `deploy/volunteer`, makes the keys and certificates, starts and stops the containers, and
shows you what is running. You never have to open a terminal.

![The desktop app's Setup page](images/desktop/setup.png)

### 1.2 Pick what this computer does

At the top of the sidebar is a three-way switch. It decides which pages you see:

| Choice | Pick it when you want to... | Pages you get |
|---|---|---|
| **Node** | lend this computer's spare power to a gateway someone else runs | Home, Activity, Files and history, Models, Network, Connectivity, Security, Containers and logs |
| **Both** | run a node and your own gateway on this one computer (a home lab) | every page |
| **Gateway** | run only a gateway that other people's computers join | Home, the Gateway pages, Containers and logs |

**Setup** and **Settings** are always at the bottom of the sidebar. **Start** and **Stop** are in the top right of
every page, next to the light and dark switch.

### 1.3 Setup: the first page you use

1. **Setup folder.** Type the `deploy/volunteer` folder of a release and press **Open**. The app checks that Docker is
   running and whether Ollama (the program that holds AI models) is already on this computer.
2. **Join a gateway** (Node only). Your gateway operator sends you a small **join file**. Import it and the app fills in
   the gateway's address, key and certificate pin for you.
3. **Choices for this computer.** Every setting is grouped (Models and Ollama, Your own gateway, Join someone else's
   gateway, Extra containers). **Hover over any setting to see what it does.** Features still being tested carry an
   orange **Experimental** tag and are off until you tick them.
4. Press **Set up**, then **Start**. Docker's output streams into the live log at the bottom of the page.

![Setup in dark mode, showing the grouped choices](images/desktop/setup-dark.png)

### 1.4 Home

A quick health check: is Docker running, is Ollama there, and which containers of this setup are up. **Logs** jumps to
a container's log and **Open Setup** takes you back to the settings.

![Home: this computer and what is running](images/desktop/home.png)

### 1.5 Node pages: lending your computer

These pages answer the questions a volunteer asks: *what is my computer doing for the network, and is it safe?*

#### Activity

Every command the gateway sent to your node, newest first: what it was (run a model, write a file, run a job), which
file or model, how it ended (**ok**, **refused** with the reason, **failed**) and how long it took. Prompts, answers and
file contents are never kept, only what happened. **Show only refused and failed** narrows the list.

![Activity: what the gateway asked of this computer](images/desktop/node-activity.png)

#### Files and history

**Folders for AI apps** at the top (since 2026-12-26) lets apps such as Claude Code or Cursor work with files on this
computer, only in the folders you add and only the way you choose there ([how it works](features/desktop-file-tool.md)).

When the network's agents work on a project copy on your computer, this page shows a git-style timeline: every file
added, changed, moved or deleted, with lines added and removed. Pick a project copy on the left; type part of a path to
filter.

![Files and history: a timeline of every change](images/desktop/node-files-and-history.png)

#### Models

What your node offers to the gateway: the models it serves, what Ollama holds on disk (size, family, digest), which
model is loaded in memory right now, and this computer's CPU, memory and graphics card readings.

![Models: what this node serves and what is in memory](images/desktop/node-models.png)

#### Network

Which gateway your node works for, how it reaches it (directly or through a relay), whether its certificate is pinned,
and whether the gateway has approved your node yet.

![Network: the gateway this node works for](images/desktop/node-network.png)

Some installers also carry a **Benchmark provider**. With it your computer measures how good public Hugging Face models are,
for a gateway that asks for it. It is off until you press **Start**, works on the processor only, and deletes each model
afterwards ([how it works](features/benchmark-desktop-kit.md)).

#### Connectivity

*Can others reach this computer without opening a port on my router?* **Check now** asks a STUN server which public
address your connection uses (public STUN servers are only asked if you tick the box). Below, you see the relay and
rendezvous services this setup uses and the state of the connectivity agent.

![Connectivity: NAT check, relays and the connectivity agent](images/desktop/node-connectivity.png)

#### Security

**Run the isolation check** starts a short-lived container that tries to reach things it must not (your home network,
your router, this computer, cloud metadata addresses) and things it must. Below that, every web request a tool sent out
through the egress proxy, and which ones were refused (private addresses, blocked hosts, limits).

![Security: isolation check and outgoing requests](images/desktop/node-security.png)

#### Containers and logs

Every container of this setup with its state, health and image, and the newest log lines of any one of them. Tick
**Follow** to watch new lines live. Long secret-looking words are masked before they reach the screen.

![Containers and logs](images/desktop/node-containers-and-logs.png)

### 1.6 Gateway pages: running your own network

A **gateway** is the front door of a network: people send it their questions, and it hands each one to a node that has
the right model. These pages are for the person who runs it.

#### Gateway overview

Version and uptime, nodes online, tokens and requests in the last 24 hours with an hourly chart, the nodes table, the
top models and the heaviest keys. From the table you can **Drain** a node (no new work), **Quarantine** it or mark it
**Ready**; **Rebalance** re-sorts nodes into clusters. Each of these asks you first.

![Gateway overview](images/desktop/gateway-gateway-overview.png)

#### Nodes and join files

How volunteers join your gateway:

1. After **Set up** and **Start**, write **one join file per volunteer** (choose where to save it and how many hours
   it stays valid) and send it to them over a private channel.
2. When their node connects, it shows up in **Nodes**. A new node gets **no work until you approve it**. Approve lets
   it receive your users' prompts; Revoke stops it at once.
3. **Load a model on nodes** asks chosen nodes to download one model, without you logging in to each machine. A node
   only does it if its owner allows pulls.

![Nodes and join files](images/desktop/gateway-nodes-and-join-files.png)

#### API keys for people

Each person who sends prompts to your gateway gets their own key. Give it a name, a monthly token limit and the lowest
trust level of nodes allowed to see their prompts. The new key is saved to a file for you to pass on privately; the
window never shows it. Deleting a key cuts that person off at once.

![API keys for people](images/desktop/gateway-api-keys-for-people.png)

#### Live jobs, Toolkit calls and Model catalog

- **Live jobs**: the newest jobs with state, stage, model, a progress bar and time left.
- **Toolkit calls**: every tool the models called (write a file, run a command): counts, errors, refusals and approvals.
  The gateway keeps no call arguments here.
- **Model catalog**: the models your gateway allows, pinned by digest, and the downloads in progress on nodes.

![Live jobs](images/desktop/gateway-live-jobs.png)

![Toolkit calls](images/desktop/gateway-toolkit-calls.png)

![Model catalog](images/desktop/gateway-model-catalog.png)

#### Why this node?

Type a model name and press **Explain**: the gateway works out where a request would go right now, every candidate's
score and why other nodes were left out. Nothing is sent and nothing is reserved.

![Why this node?](images/desktop/gateway-why-this-node.png)

#### Agent runs and Missions

- **Agent runs**: every agent run on your gateway with its steps, tool calls, tokens and any approval it waits for.
  Only summaries are shown, never prompts or results.
- **Missions**: **Autopilot** and **Auto Improve** missions (longer jobs that plan, edit and test a project) with their
  cycle, checks passed, tasks done and tokens. You can **Pause** or **Stop** any mission, and open the **Dossier** of a
  finished one.

![Agent runs](images/desktop/gateway-agent-runs.png)

![Missions](images/desktop/gateway-missions.png)

#### Federation

Gateways can team up. **Member of a hub** shows the link from your gateway to a hub that sends it spare work. **Hub for
other gateways** lists member gateways that joined yours: approve them, choose their trust level and cluster, make them
public, or revoke them.

![Federation](images/desktop/gateway-federation.png)

#### Experimental

Which experimental features run on your gateway, their limits, and the idle-evaluation scores (idle nodes answer short
questions with known answers to measure models). **Switch every mission off** is the big red button.

![Experimental](images/desktop/gateway-experimental.png)

#### Gateway settings

Every gateway setting with its default, range and help. Type `NAME=value` lines into **Check a change** to test them
against the gateway's own start-up rules before saving. Saved settings apply each time the gateway starts. Secrets are
never shown here; they are set in Setup.

![Gateway settings](images/desktop/gateway-gateway-settings.png)

#### Audit log

Every admin change and every refused admin request: when, what, which key, and from where. Filter by kind.

![Audit log](images/desktop/gateway-audit-log.png)

### 1.7 Account: sign in with a P2P-AI account
The **Account** page (bottom of the sidebar) signs you in with your P2P-AI account in your own browser. It shows your
account, lets you pick your own password when the operator gave you a one-time one, lists where you are signed in (End
signs a device out), and signs you out. On a gateway computer, **Use for my gateway** fills Setup's account option so
people with an account at that service can use your gateway, and **Check my gateway** tests it. Details:
[features/desktop-account-sign-in.md](features/desktop-account-sign-in.md).

### 1.8 Settings, light and dark

**Settings** picks the theme: follow your system, light or dark. The header button switches at any time.

![Gateway overview in dark mode](images/desktop/gateway-gateway-overview-dark.png)

![Nodes and join files in dark mode](images/desktop/gateway-nodes-and-join-files-dark.png)

![Models in dark mode](images/desktop/node-models-dark.png)

---

## Part 2. The website

The website (`P2P-AI-Web/`) is where people chat with the network, and where an admin manages it from a browser. The
all-in-one setup serves it at `http://localhost:3000` on the gateway's computer.

### 2.1 Welcome and sign-in

The front page explains the four clusters of the network and how to join. Sign in, or create an account if the
operator allows sign-ups.

![The website's front page](images/web/landing.png)

![Sign in](images/web/sign-in.png)

### 2.2 Chat

Pick a model (or let the network choose), optionally a project, type your question and press **Send**. Each answer
shows which model answered, how many tokens it used and how long it took. Your chats are listed on the left.

The picture shows the website's built-in **simulation mode**, which answers without a real model so the site can be
tried and tested on its own. Connected to a gateway, the same page shows the model's real answer.

![Chat](images/web/chat.png)

### 2.3 Getting started, projects, keys and usage

- **Getting started** ticks off the first steps as you do them: ask something, make a project, create an API key, turn
  on two-factor sign-in, and (optionally) contribute a machine.
- **Projects** keep their own instructions (for example "answer as a friendly travel guide"). Every chat in the
  project, and every API call with the project's `X-P2P-Project` header, gets them.
- **API keys** let your own programs call the network with the OpenAI-style or Ollama-style API. A new key is shown
  once; keep it in a password manager.
- **Usage** shows your monthly and daily limits, tokens per day and per model.

![Getting started](images/web/getting-started.png)

![Projects](images/web/projects.png)

![API keys](images/web/api-keys.png)

![Usage](images/web/usage.png)

### 2.4 Join the network and support it

**Join the network** shows how many machines are online and lets you enrol your own: name it, press **Get command**,
and run the one-time command it gives you on that machine. **Support the network** (readable without an account)
explains what each cluster needs and what runs on a volunteer's machine.

![Join the network](images/web/join-the-network.png)

![Support the network](images/web/support.png)

### 2.5 Account security

Turn on **two-factor authentication** with any authenticator app (Aegis, Google Authenticator, Microsoft
Authenticator, 1Password and others), so a leaked password alone cannot open your account.

![Account security](images/web/account-security.png)

### 2.6 Admin pages

Admins see three more pages:

- **Overview**: peers online, requests and tokens, and the clusters with their routing policy.
- **Peers and models**: every machine with its hardware and the model slots it hosts; approve, assign or change them.
- **Users and caps**: default limits for regular users, each user's role, usage and override cap, and the audit log.

![Admin overview](images/web/admin-overview.png)

![Peers and models](images/web/admin-peers.png)

![Users and caps](images/web/admin-users.png)

---

## Part 3. How it keeps you safe

In plain words (the full threat model is in [security-model.md](security-model.md)):

- **Your computer opens no port.** A node always calls the gateway, never the other way round.
- **Signed work only.** The gateway signs every job; your node checks the signature, runs only models you listed, and
  never runs a shell command from the network.
- **New nodes wait for approval**, and **new keys and join files are never shown on screen**; they are saved to files
  for you to pass on privately. The admin key stays inside the app's Rust core and never reaches the page.
- **Everything that changes something asks first**, with **Cancel** as the default answer.
- **Text stays text.** Names, paths and log lines from the network are shown as plain text, never run as code
  (CWE-79), and the desktop window runs under a strict Content-Security-Policy.
- **Isolation you can check yourself** on the Security page.

Following these controls does not by itself make a deployment compliant with any standard; that needs an assessment.

## Part 4. Retaking the screenshots

The pictures in `docs/images/` are made by scripts, so they can be retaken after any change to the interface:

| Pictures | Command | Notes |
|---|---|---|
| `docs/images/desktop/` (27) | `cd P2P-AI-Desktop/app && npm run build && node tests/docs-shots.mjs` | Uses the same mocked Rust core as `tests/ui-smoke.mjs`; no Docker needed |
| `docs/images/web/` (13) | `cd P2P-AI-Web/TypeScript && npx next build && node scripts/docs-shots.mjs` | Starts the site in simulation mode with a throwaway database and a random admin password. Set `CHROMIUM_PATH` if Playwright's own browser is not downloaded |

Both need Playwright with Chromium. Details: [commands/docs-screenshots.md](commands/docs-screenshots.md). Test
evidence for the current pictures: [desktop run](../HistoryTest/runs/2026-11-17_224837Z_docs-shots_858ff7d/RUN.md)
and [website run](../HistoryTest/runs/2026-11-17_224909Z_docs-shots_858ff7d/RUN.md).
