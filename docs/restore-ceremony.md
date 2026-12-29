# Restore ceremony

Print this. Keep it with the recovery words.

## You need

- The 24 recovery words, or 2 of the 3 shares.
- The writer account address (r...).
- One of: a server with history (`--rpc mainnet` works for recent backups; older ones need a full-history server), or the dump file `<id>.dump.json`.
- The bundle file `<id>.bundle` if you have it.
- xrplbak built from the tagged source on the new host.

## Steps

1. Build: `git clone https://github.com/justinnevins/xrplbak && cd xrplbak && git checkout v1.1.13 && make build`.
2. Dry run: `bin/xrplbak-linux-amd64 restore --rpc mainnet --bundle /path/to/<id>.bundle`. Enter the words when asked. Without a key file the tool asks for the account address too.
3. Read the Discovery block. The starred line is the backup that will be restored. A WARNING about rollback means someone moved the anchor; the tool already picked the newest authenticated backup. A WARNING that a newer backup was started but is incomplete means a backup run was cut off, often by the failure you are recovering from. The starred backup is the newest complete one, and the exit code stays 0.
4. Read the Files block. `complete` means the bytes match the original. `PARTIAL` means content is missing from the file (the bundle was missing or only partly present); the "Before starting the server" list says what to re-enter.
5. Look at the temp directory it printed. Compare with what you expect.
6. If the old host still exists, stop xrpld there. One validator token must run in one place.
7. Write: add `--write --target /etc/xrpld` (or the legacy path). Add `--force` only if you mean to overwrite. The config goes in the target folder. A file that was in a subfolder of the config's folder, such as `vl/validators.txt`, goes in the same subfolder of the target. A file from anywhere else goes in the target folder under its own name, and a `NOTE` line says where it was, so you can move it back.
8. If the validator token was not restored, run `validator-keys create_token` with the offline master key, add `[validator_token]`, and update the offline key file's backup.
9. Set owner and group. Restore keeps each file's mode, not its owner or group, so the files belong to whoever ran restore. Find the user xrpld runs as: `systemctl show -p User xrpld`. Then either `chown` the files to that user and `chmod 0600` the config, or keep them owned by root with `chgrp` to that user's group and `chmod 0640`. If restore made a subfolder for a file (mode 0750), give the subfolder the same owner or group. Check it without printing anything: `sudo -u <user> test -r /etc/xrpld/xrpld.cfg && echo readable`. xrpld does not start if it cannot read its config. Then start xrpld and check `server_info`.
10. Take a fresh backup from the new host.

## If something fails

- "no backup authenticates": wrong words, wrong account, or wrong epoch. Try `--epoch N` if you rotated.
- "chunk k of n missing ... searched ledgers A to B": the server lacks history. Use a full-history server or the dump file.
- "bundle belongs to backup X": you have a bundle from another run. Find the one whose id matches the starred backup.
