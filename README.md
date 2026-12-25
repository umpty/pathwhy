<img src=".github/logo.svg" width="72" height="72" alt="">

# pathwhy

Explains why a user or process can or cannot read, write, execute, create or delete a path.

Not released yet.

## Install and update

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- pathwhy
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/pathwhy` and `brew upgrade`.

## Usage

```sh
sudo pathwhy read /srv/media/films/dune.mkv --user jellyfin
```

```
denied    jellyfin cannot read /srv/media/films/dune.mkv
because   entering /srv/media takes x. jellyfin is neither its owner ann nor in its group media, and others have ---
and       reading /srv/media/films/dune.mkv takes r. jellyfin is neither its owner ann nor in its group media, and others have ---
fix       setfacl -m u:jellyfin:--x /srv/media
            jellyfin can then use what is open in it
          setfacl -m u:jellyfin:r-- /srv/media/films/dune.mkv
            jellyfin can then read it
```

The first reason is the one that decides. The later ones would refuse next. Nothing is changed: the fix is yours to run. It gives the missing right to this one user and to nobody else. Where the system has no such change, as with a read-only mount, the output says who else gains, or gives advice in place of a command.

Below each command is everything that it opens. To delete one file on Linux, for example, somebody has to be able to remove and replace everything in its directory. A key of `ssh` is not opened to others on Linux, because `ssh` refuses it from then on. There is a warning when a command gives away another private key, gives a home directory a mode that `sshd` refuses, or opens a socket such as that of Docker, which amounts to root.

Without `--user` the question is about yourself. More examples:

```sh
pathwhy write notes.txt
pathwhy delete /tmp/report --user ann
pathwhy create /srv/uploads/new.jpg --user www-data
pathwhy execute /opt/app/run --steps
pathwhy read /srv/media/films --user jellyfin --group media
sudo pathwhy write /var/lib/app --pid 812
```

`--group` asks what a membership would change, before you give it. `--pid` asks for a running process, with the groups and capabilities it really has. On Linux it also uses the files and mounts that the process sees, which matters for a container and for a service that systemd shields.

Run it with `sudo` when a directory on the way is closed to you. The suggested `setfacl` is in the package `acl` of most Linux distributions.

### In a script

```sh
pathwhy read --quiet /etc/ssl/private/site.key --user www-data || exit 1
pathwhy write --json /srv/uploads /srv/cache --user www-data
```

| Exit code | |
|---|---|
| 0 | allowed |
| 1 | denied, for at least one path |
| 2 | wrong usage |
| 3 | unknown, because something could not be judged or examined |

`pathwhy help read` describes the JSON output. `pathwhy completions <shell>` prints a completion script and `pathwhy man` the manual page.

### What it judges

- Every directory on the path, and every symbolic link in it.
- Owner, group and mode, access control lists of Linux and of macOS, and the capabilities of the process.
- The sticky bit, immutable and append-only flags, and read-only, `noexec`, `nodev` and `nosymfollow` mounts.
- Read-only snapshots of btrfs, fs-verity, and a file in use as swap.
- `fs.protected_symlinks`, which stops even root, and mounts that a user made for nobody else.
- The interpreter of a script, and whether it can read the script. The loader of a program.
- What systemd hides from a service or mounts read-only for it. The answer names the setting of the unit.

Where something else has a say, the answer is `unknown` and names it: SELinux, a process that AppArmor confines with another profile than that of Docker, network file systems, file systems with a program behind them such as mergerfs and sshfs, `/proc` and other file systems with rules of their own, owners that have no number in a user namespace, new files under an idmapped mount, a path that becomes longer than the system can look up, and on macOS the privacy protection, the system integrity protection and the sandbox of a process. A device other than `/dev/null` and its like is `unknown` for another user or process, because the control group of a container or a service can refuse it. For yourself the kernel is asked too, which settles SELinux, NFS and devices when you read, write or execute.

Not seen, and not mentioned in an answer, are Landlock, seccomp, a full disk, a quota, a program that is written to while it runs, the libraries that a program loads, and on macOS the signature of a program.

### How it is tested

`make kernel` makes random directory trees with owners, modes, access lists, flags, links and mounts, asks about random paths in them, and then really tries each access as each user. The answer and the error have to be the same every time. It also runs the suggested commands, and checks that they are enough and that no other user gained or lost anything, unless the output said so. On Linux 540,000 answers about 1,000 trees and on macOS 96,000 answers about 400 trees had no difference. A smaller number is compared with every change, on both systems.

What random trees do not lead to is made by hand and compared in the same way: a chroot, mounts of a process alone, units that systemd shields, idmapped mounts, user namespaces, a container of Docker, a read-only snapshot, mergerfs, bindfs, a control group that refuses devices, very deep files, and files that no kernel runs.

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
