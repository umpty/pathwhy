# Brief

| Field | Value |
|---|---|
| Size | tool |
| Blueprint | [cli.md](https://github.com/umpty/handbook/blob/main/blueprints/cli.md) |
| Stack | rust |
| Owner | ssl |

## Problem

`Permission denied` does not say where or why. The file may be fine and a directory above it closed. The mode may allow it and the mask of an access list may not. A flag, a mount option, a sticky directory or a setting of the kernel may refuse, even to root. Finding out takes `namei`, `getfacl`, `lsattr`, `findmnt` and `id`, and knowing in which order the kernel combines them. It ends too often in `chmod 777`.

## Users

People who run services or share files on Linux or macOS and are at home in a terminal: administrators, developers, people with a server at home. They know what an owner and a mode are, and not every rule after that.

## Prior art

Each tool that was used was built and run in a container, first on nine awkward files made by hand, and then on 40 random trees with 5036 questions, whose answers were compared with what the kernel did.

| Tool | Used or read | Gets right | Gets wrong | We take |
|---|---|---|---|---|
| denied 0.1 (scotthowson) | Used | Layers in order, containers, says when it is not sure | 495 of 5036 answers wrong, most of them behind a symbolic link, whose directories it does not check. Suggests `setfacl -m u:bob:w`, which takes the read right that bob had, and widens the mask for every other entry. Shows one blocked place at a time. No JSON, no create or delete, Linux only | The question it asks the kernel for the caller |
| whydenied 0.1 (sureshsoudararajan) | Used | All blocked directories at once, JSON, a clear chain of directories | 502 of 5036 wrong, for the same reason. The same `setfacl` commands. No create or delete, Linux only | Every blocked place in one answer |
| namei -l (util-linux) | Used | Lists owner and mode of every directory and link | Leaves the judgement to the reader, and knows no access lists, flags or mounts | The steps |
| explain (libexplain 1.4) | Used | Complete sentences for a failed call | Only for the caller, ignores access lists | Naming the class that applies |
| permwhy (ShahuRonghe) | Used | | Answers `not implemented` | |
| why-denied (doper1) | Read, its manual | Explains a failed command at the moment it fails | A library loaded into every program. No question in advance. Suggests `chmod o+r /etc/shadow` | |

Not one of them runs on macOS.

## What makes this one worth using

1. **The answer is right.** It is compared with the kernel on hundreds of thousands of random questions, on both systems, with the error as well as the verdict, and there may not be one difference.
2. **The fix opens nothing else.** Every command gives the missing right to the one user who asked, and says all that comes with it. It keeps the rights that user had, and the mask of an access list is not widened for others. Where the system has no such change, the output says who else gains. The test runs the commands and checks everybody else.
3. **It asks more.** Create and delete, a running process with its capabilities and its container, several paths at once, on Linux and macOS.
4. **It says what it does not know** and does not guess.

## Stack

Rust: it ships as one static binary to people without a toolchain, and starts instantly ([stack.md](https://github.com/umpty/handbook/blob/main/stack.md), step 3). Python was ruled out because it would have to be on every server that has the problem.

## Scope

- `read`, `write`, `execute`, `create` and `delete` for one or more paths.
- For the caller, another user, a user with more groups, or a running process.
- The rule that decides, every other rule that refuses, and the commands that would lift them.
- Text, JSON and an exit code.

## Non goals

- Changing anything. There is no option that runs the fix.
- Judging the policy of SELinux, AppArmor or any other security module.
- Watching commands and explaining them as they fail.
- Network ports, Windows, and access lists of the NFSv4 kind on Linux.

## Updates

One command installs and updates it on Linux and macOS, with the umpty installer or Homebrew. Nothing is stored, so there is nothing to migrate.

## Budgets

`cargo bench` runs the measurements in `benches/budgets.rs`, each 200 times. The 99th percentile on an Apple M4 Max, for Linux in a container:

| Budget | Target | Linux | macOS |
|---|---|---|---|
| Start, `--version` | under 50 ms | 1 ms | 4 ms |
| One question about a path of ten directories | under 50 ms | 1 ms | 7 ms |
| The same about another user | under 50 ms | 2 ms | 10 ms |

Most of the time goes to `id`, which knows the groups of an account.

## Entry points

| Input | Defended against |
|---|---|
| Arguments | Parsed into types first. A path is never handed to a shell. Longer paths than the kernel takes are refused as the kernel does |
| File names | Any bytes. Control characters, characters that reorder text or that nobody sees, and wide gaps are escaped for people, and a name with a space is in quotes. JSON has them exact. In a suggested command every POSIX shell reads the same bytes |
| Files on the way | Looked at, never opened, except the start of a regular file that would be executed and the name of its loader, the first 32 KiB of a file that a fix would open, to see a private key, and the names in a directory that would be deleted. Opened without waiting, so a pipe that takes the place of a file cannot stop it |
| Symbolic links | Followed in the text of the path, at most as many as the kernel follows. Links of `/proc` are not followed |
| Access lists, `/proc/<pid>/status`, `/proc/<pid>/mountinfo` | Another shape than the documented one is refused or left out. The parsers are tested with random input |
| Users and groups | Asked from `id` and `getent`, or on macOS from `id`, `ps` and `dscacheutil`, with the name as one argument. A name that starts with a dash is refused |
| A tree that others change during the run | The answer describes what was there at each step. Nothing is written, so nothing can be redirected |

Out of scope: a tree that changes between the answer and the command that the user runs. SELinux, Smack and network file systems were not tried on a real system: the answer for them is `unknown`, and the tests give the program what such a system would say.

## Choices

- **Paths count from the root.** A process that stands in a directory can open `file` there although it could not get there again. That holds for this one process and explains nothing, so a relative path is taken as the full one.
- **All refusals and not only the first.** Opening the first directory only to meet the next refusal is the frustration this tool is for. The first one decides, the others are what would refuse next.
- **An access list entry and not a group.** Adding a user to a group opens every file of that group. `chmod o+r` opens the file to everybody. An entry opens one file to one user. Where the file system has no lists there is advice and no command, except for the group a user is in already.
- **A key of `ssh` gets no command.** The mask of an access list shows as the bits of the group, and `ssh` refuses a key that has any. A key that cannot be read is known by its name, and the advice says that it may be one. On macOS an entry leaves the mode alone, so there is a command. Other keys are shared with a group on purpose, so they get a command and a warning.
- **The profile of Docker.** `docker-default` allows every file outside of `/proc` and `/sys`, which are not judged anyway. So it is a note and leaves the verdict.
- **An empty mask.** Linux does not look at an access list when the group bits of the mode are all zero, and gives the users in it what everybody has. Every new entry ends that. The output says so, because those users then lose something.
- **A denial that macOS forgets.** When somebody enters a directory whose mode lets everybody in, and no denial in its access list was met before the entry that allows it, the kernel remembers that the directory is open to all, and the denials that come later stop counting. So no entry is suggested that would make that happen. A list that has this order already is judged as it is written.
- **The kernel as a second opinion.** For the caller, and for others when root asks, the kernel is asked with `access` as well. Its yes settles a doubt, except where `access` does not say what `open` does. With mergerfs, bindfs, CIFS or virtiofs the kernel compares the mode, and the program or the server refuses when the file is opened, so the answer stays `unknown` there. Its no wins over everything.
- **Devices are not judged for others.** The rules of a control group are a program in the kernel that cannot be read back. Only the devices that every container gets are taken as open.
- **Links before a slash on macOS.** There `rmdir link/` removes the directory behind the link. For a link to a link macOS 26 and 27 differ, so the answer is `unknown`.
- **`id` and `getent` for accounts.** Accounts can come from a directory service that a static program cannot reach.
- **Not judged is not allowed.** The exit code for `unknown` is 3, so a script does not take it for a yes.

## Deviations

- **No Windows build.** It has other rules for everything this tool explains.

## Done

- No difference with the kernel, in verdict and error, on 500,000 random questions on Linux and 100,000 on macOS, and on a smaller number of them with every change.
- Every suggested command is enough, and nobody else gains or loses by it, in the same runs.
- Every option, exit code and JSON field is documented and tested.
- The budgets are met.
