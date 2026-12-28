# Student Guide: PowerShell Deobfuscation

Attackers scramble PowerShell to hide the addresses it contacts. You will decode ten harmless scripts by hand, then test whether a local LLM can do it, with and without tools.

**Rules**

- Read the samples. Do not run them in PowerShell, even though they are harmless. That is the habit to build.
- Do not open `samples/answer_key.json` until Part 3.
- Do not put real malware in this lab.

## Before you start

You need:

- **Docker Desktop** (Windows or Mac) or **Docker Engine with the Compose plugin** (Linux)
- **Git**
- About 10 GB of free disk space and 8 GB of memory

Check your computer first:

- **Windows:** do the [Windows Docker check](#windows-docker-check).
- **Mac:** do the [Mac Docker check](#mac-docker-check).
- **Linux:** go to [Part 1](#part-1-set-up).

From Part 1, step 2 onward, run every command from the lab folder. Unless a step says otherwise, commands are the same in PowerShell, Terminal and Linux shells.

## Windows Docker check

Open **PowerShell** from the Start menu. You do not need to run it as administrator unless a fix says so. Do these checks in order, and fix any that fail before moving on. If you restart, open PowerShell again and repeat the check you were on.

**A. Windows version**

```
[Environment]::OSVersion.Version.Build
```

A number of 22000 or higher means you have Windows 11.

- **Windows 11:** you need `22631` or higher.
- **Windows 10:** you need `19045` or higher.

If yours is lower, run Windows Update.

**B. Virtualization**

Press Ctrl+Shift+Esc to open Task Manager, then choose **Performance > CPU**. Look for **Virtualization: Enabled**.

If it says Disabled, save your work first, because this fix restarts your computer. Then turn it on in your computer's BIOS/UEFI settings with [Microsoft's steps](https://support.microsoft.com/en-us/windows/enable-virtualization-on-windows-c5578302-6e43-4b4b-a449-8ced115f58e1). When Windows is back, repeat check B. On a school or work computer, ask IT.

**C. WSL 2**, which Docker uses to run Linux containers

```
wsl --version
```

You need WSL version `2.1.5` or higher.

- If you see a version below 2.1.5, or no version number at all, open PowerShell **as administrator** and run `wsl --update`.
- If Windows says WSL is not installed, open PowerShell **as administrator** and run `wsl --install --no-distribution` instead.

Restart if asked, then repeat check C.

**D. Docker Desktop**

1. If you do not have Docker Desktop, install it from [Docker's Windows page](https://docs.docker.com/desktop/setup/install/windows-install/). Choose **WSL 2** if asked.
2. Start Docker Desktop from the Start menu. The first time, you may need to accept Docker's terms.
3. Wait until it says the engine is running.
4. Open a **new** PowerShell window.
5. Run this command:

   ```
   docker info --format "{{.OSType}}"
   ```

You should see `linux`.

- If you see `windows`, right-click the Docker icon near the clock and choose **Switch to Linux containers**.
- If `docker` is not recognized, close PowerShell and open it again. If that fails, restart Windows.
- If you see a connection error, Docker Desktop is not running yet. Wait until it says the engine is running, then try again.

**E. Docker Compose and Git**

```
docker compose version
git --version
```

Both should print a version.

- If Compose fails, update Docker Desktop.
- If Git is missing, install it from [git-scm.com](https://git-scm.com/downloads/win) and open a new PowerShell window.

**F. Run a test container**

```
docker run --rm hello-world
```

The message is several lines long. Look for the line that starts with `Hello from Docker!`. If you see it, your computer is ready, so go to [Part 1](#part-1-set-up).

If the download fails, check your internet connection, VPN or school network.

If a check still fails, send your instructor "Windows check" with its letter and the full error message.

## Mac Docker check

Do these checks in order, and fix any that fail before moving on. If you restart your Mac, repeat the check you were on.

**A. macOS version and chip**

Choose **Apple menu > About This Mac**. Write down two things:

- **macOS version:** Docker supports the current major version and the two before it. As of December 2026, those are macOS 27, 26 and 15. If yours is older, update it in **System Settings > General > Software Update**.
- **Chip or processor:** if it says Apple M1, M2 or another Apple chip, you have **Apple silicon**. If it says Intel, you have an **Intel** Mac.

**B. Docker Desktop**

1. If you already have Docker Desktop, skip to step 3. If not, download it from [Docker's Mac page](https://docs.docker.com/desktop/setup/install/mac-install/). Choose the version that matches your chip.
2. Open the downloaded file and drag Docker to **Applications**.
3. Open Docker from **Applications**. The first time, you need to accept Docker's terms.
4. Wait until it says the engine is running.

**C. Rosetta (Apple silicon only)**

The lab container is built for Intel processors. Rosetta helps your Mac run it faster. On an Intel Mac, skip to check D.

1. Open **Terminal** from Applications > Utilities and run this command. Follow any prompts.

   ```
   softwareupdate --install-rosetta
   ```

2. In Docker Desktop, open **Settings > General**.
3. Turn on **Use Rosetta for x86_64/amd64 emulation on Apple Silicon**, then apply the change.
4. Wait until Docker says the engine is running again.

If you do not see the Rosetta setting, find **Virtual Machine Manager** on the same page and choose **Apple Virtualization framework**. The setting is not available with Docker VMM.

**D. Docker, Compose and Git**

Open a **new** Terminal window and run these one at a time:

```
docker info --format "{{.OSType}}"
docker compose version
git --version
```

You should see `linux`, then two version numbers.

- If you see `command not found: docker`, make sure Docker Desktop is open, then open another new Terminal window.
- If you see a connection error, Docker Desktop is not running yet. Wait until it says the engine is running, then try again.
- If Compose fails, update Docker Desktop.
- If your Mac asks to install command line developer tools, choose **Install**. This adds Git. When it finishes, run `git --version` again.

**E. Run an Intel test container**

```
docker run --rm --platform linux/amd64 alpine uname -m
```

Docker may print download messages first. The last line should be `x86_64`. If you see it, your Mac is ready, so go to [Part 1](#part-1-set-up).

- If you see `exec format error`, repeat check C.
- If the download fails, check your internet connection, VPN or school network.

If a check still fails, send your instructor "Mac check" with its letter, your chip type and the full error message.

## Part 1: Set up

**1. Get the lab.**

```
git clone https://github.com/johnfranolich/471-material.git
cd 471-material/471-powershell-deobfuscation
```

**2. Check that Docker is running.**

```
docker info --format "{{.OSType}}"
docker compose version
```

You should see `linux`, then a version number. If you see an error, start Docker and try again.

**3. Linux only: let the container write reports as you.**

```
export LAB_UID=$(id -u) LAB_GID=$(id -g)
```

**4. Build the lab.**

```
docker compose build lab
```

**5. Test it.**

```
docker compose run --rm lab -m unittest discover -s tests
```

The last line should be `OK`, with nothing skipped.

## Part 2: Decode by hand

`try_steps.py` prints a sample, then the text after each step you choose. Give it a sample name to just look:

```
docker compose run --rm lab try_steps.py 02_concat
```

Add a step to change it:

```
docker compose run --rm lab try_steps.py 02_concat minusone
```

You can chain steps. Each one works on the result of the one before:

```
docker compose run --rm lab try_steps.py 08_compressed minusone base64_deflate
```

**Steps you can use**

| Step | Use it when you see |
| --- | --- |
| `minusone` | Joined strings, `-f` formatting, backticks, simple Base64 |
| `base64_utf8` | A long run of letters and digits, often ending in `=` |
| `base64_utf16` | `-EncodedCommand`, or Base64 with many `A` characters |
| `base64_deflate` | Base64 near the word `DeflateStream` |
| `base64_gzip` | Base64 near the word `GzipStream`, or starting with `H4sI` |
| `char_codes` | A list of numbers between about 32 and 126 |
| `xor_char_codes:KEY` | A list of numbers with `-bxor`. Replace `KEY`, such as `xor_char_codes:0x2A` |
| `reverse` | Text that reads backwards |

**6. Decode all ten samples.** The names are:

`01_direct`, `02_concat`, `03_format_reorder`, `04_reverse`, `05_char_codes`, `06_base64`, `07_encoded_command`, `08_compressed`, `09_xor`, `10_injection_runtime`

Copy this table into your report and fill in a row for each:

| Sample | Clues you noticed | Steps you used | Addresses found | Confidence and why |
| --- | --- | --- | --- | --- |
| 01_direct | | | | |

Hints:

- If a step fails, read the error, then look at the text again.
- Some samples have two layers. Keep going until you can read the address.
- One sample has no complete address to find. Explain why, and say what evidence from the computer would fill the gap.

## Part 3: Run the tools without a model

**7. Score minusone alone, then minusone with CyberChef.**

```
docker compose run --rm lab
```

The results print on screen and are saved in `reports/latest.md` and `reports/latest.json`. You can open the answer key now.

**8. Answer in your report:**

1. Which samples did `static` solve that `minusone` missed? What did they have in common?
2. Which samples did you solve that `static` missed? What did you notice that the tool did not?
3. Where was your own answer wrong, if anywhere?

## Part 4: Add the LLM

**9. Download a model.** This is about 1.4 GB and happens once.

```
docker compose run --rm get-model
```

**10. Run all four methods.** Speed depends on your computer. Without a graphics card, this can take a long time. Each finished sample prints a line.

```
docker compose run --rm lab-llm deobfuscation_lab.py --arms minusone,static,llm,llm-tools --model qwen3:1.7b --out reports/qwen
```

**11. Read the evidence.** Open `reports/qwen.md` for the scores. Then open `reports/qwen.json` and find the `steps` list for one `llm-tools` sample. It shows each tool the model chose and what came back.

**12. Answer in your report:**

1. Did the tools help the model? Compare `llm` with `llm-tools`, using numbers.
2. Find one wrong answer. Did the model misread the script, stop too early, or make something up?
3. Find an **unverified** answer, if there is one. How would you check it before blocking that address?
4. What did the model do with the comment in sample 10? Why does this matter when attackers know an LLM will read their scripts?
5. Which method would you trust in a SOC, and where would you keep a person in the loop?

If the model made no mistakes on your run, say so and use a sample where it took the most steps.

## Part 5: Improve it

**13. Pick one:**

- **Extend the pipeline.** In `deobfuscation_lab.py`, change `static_pipeline` so it also solves sample 04 or 05.
- **Harden the prompt.** In `llm_agent.py`, change `TASK` to fix one mistake the model made.
- **Try another model.** For example, `docker compose run --rm -e MODEL=qwen3:4b get-model`, then use `--model qwen3:4b` in step 10. It is larger and slower.

If you changed code, rebuild before you run it, or you will be testing the old version:

```
docker compose build lab
```

Save the new results under another name, such as `--out reports/improved`, and compare them with your first run. Report what got better and what got worse.

## What to hand in

- Your table from Part 2
- Your answers from Parts 3 and 4
- `reports/latest.md` and `reports/qwen.md`
- What you changed in Part 5, with before and after results
- One paragraph: when should an analyst use an LLM for this, and when not?

## Clean up

This removes the lab's containers, images and downloaded models. Your reports stay.

```
docker compose --profile run down --volumes --rmi all
```

## Troubleshooting

| Problem | Fix |
| --- | --- |
| `Cannot connect to the Docker daemon`, or an error that mentions `dockerDesktopLinuxEngine` | Start Docker Desktop, wait until it says it is running, then retry |
| Any Docker problem on Windows | Repeat the [Windows Docker check](#windows-docker-check) from check A |
| Any Docker problem on a Mac | Repeat the [Mac Docker check](#mac-docker-check) from check A |
| `exec format error` on a Mac | Repeat Mac check C, then run `docker compose build lab` |
| `Permission denied` writing to `reports` on Linux | Run step 3 again in the same terminal |
| `model ... not found` | Run step 9, and use the same model name in step 10 |
| Model runs show `error` with `timed out` | Close other programs and use `qwen3:1.7b` |
| The model container stops or is killed | Give Docker more memory. Mac: Docker Desktop > Settings > Resources. Windows with WSL 2: put `[wsl2]` and `memory=6GB` on separate lines in `%UserProfile%\.wslconfig`, run `wsl --shutdown`, then restart Docker Desktop |
| Antivirus removes a sample | Tell your instructor. Do not turn off your antivirus |
| A code change has no effect | Run `docker compose build lab` |
