# Church-Overlay

## Windows church PC

[Download the portable Windows x64 ZIP](https://github.com/Levi-LMN/Church-Overlay/raw/refs/heads/main/Church-PC-Windows-x64.zip).
Extract all files to a writable folder, then double-click **START CHURCH.cmd**.
See [the setup guide](READ%20FIRST.txt) for ATEM, phone and OBS instructions.
The portable copy creates its own local database. Keep the same folder between services.
### Pair the online library once

1. Deploy the same version to cPanel and restart Passenger. Sign in at
   [Admin settings](https://overlay.chriscochurchthika.org/admin/settings#library-link).
   Under **Church PC sync**, generate a read-only pairing key and copy it.
2. On the church PC, open [Online library](http://127.0.0.1:5000/library/setup),
   paste the key and click **Connect library**. Confirm the counts before going offline.
3. Add or edit saved ministers, ticker messages and sermons online. The PC pulls
   updates over HTTPS every minute. Open controllers refresh within another 10 seconds.
   Use **Sync now** to refresh early. Local items, temporary content, accounts,
   overlays and switcher state are never uploaded. Removing an online item removes
   it from future choices without changing a live overlay.

The PC stores its pairing key and last good copy under `instance/library.*`.
Keep this folder private. The online server stores only a key digest. Generating
another key invalidates the previous key. Revocation does not erase offline copies.
To upgrade the PC, stop the server and extract the new ZIP into the same folder,
keeping the instance directory. The ZIP contains no database or credentials.

## cPanel

Passenger imports `app` from `run.py` without starting Waitress. Set
`ATEM_SERVER_MODE=hosted` in the Python app environment and restart the app after deployment.
Back up the hosted database before updating. The repository tracks `instance/obs_overlay.db`.

## ATEM Mini Pro and mobile control

Run the app on the PC that can reach the ATEM by Ethernet. USB remains available to OBS.
Use a trusted production network. When login is off, anyone who can reach the panel
can operate the cameras. Keep the server off guest Wi-Fi and the public internet.

1. On this Windows PC, double-click **Start Production.cmd** and keep the window open.
   For a new install, create a Python 3.12 virtual environment named `venv` and run
   `venv\Scripts\python.exe -m pip install -r requirements.txt` first.
2. Sign in as an admin on the PC. Open **Settings → ATEM camera switcher → Find devices**.
   Select the correct ATEM and press **Save & connect**. If discovery finds nothing,
   copy the switcher's Ethernet IPv4 address from Blackmagic ATEM Setup. The app saves the
   chosen address and reconnects to it. A DHCP reservation helps keep the address stable.
3. If Google sign-in is unavailable, stop the server and launch from the project directory
   with `venv\Scripts\python.exe -B run.py --atem-ip 192.168.1.240`, replacing the example
   with the actual switcher IP. This saves the same setting locally.
4. Join production Wi-Fi on your phone. Open the **Phone panel** URL printed by the launcher.
   Choose the PC address on that network if multiple addresses appear. The OBS browser
   source on this PC is `http://127.0.0.1:5000/display/`. Use this same server for the
   phone and OBS.
5. Rehearse before broadcasting. In Manual, confirm Program and Preview
   against multiview. Change Preview on the physical ATEM and watch the phone follow.
   Choose a different Preview on the phone and check the ATEM. Test Cut and Auto off air.
   **Tap to cut** changes Program immediately. **Tap to auto** confirms Preview then
   triggers the selected hardware transition. **Manual** lets you preview before taking.
   The browser remembers your choice.

Admins can open Admin > Settings > ATEM camera switcher to name each input
and set its seconds on air. Display names are app-only. Input 4 defaults to Lyrics.
Hosted camera commands are disabled. Use the local panel to reach the ATEM. The production launcher identifies itself as local. Passenger, the church domain and common
hosting environment markers identify hosted processes, and other deployments
show an unknown location. Set ATEM_SERVER_MODE=hosted or local to override.
Only the switcher handshake confirms connectivity.
Defaults are 30, 6, 6 and 0. Zero skips an input. Enable at least two.
Start rotation uses cuts in Manual or Tap to cut, and transitions in Tap to auto.
It holds the current enabled shot first, then cycles in input order. Timing changes
apply on the next start. Rotation continues after closing the browser. Stop it from
any controller or switch manually. A lost connection stops rotation.

Camera buttons display source names and selection status. Monitor video on ATEM multiview.
The panel reads hardware state about four times per second while Cameras is visible.
After a lost connection allow a few seconds for detection. Unconfirmed commands are never
replayed. If disconnected, use the physical panel and check the saved IP, network and power.
The server must reach UDP 9910 on the switcher. Discovery uses local multicast DNS.
Run one server process with threading so connected phones share the same switcher session.

### Verification

`venv\Scripts\python.exe -B -m unittest discover -s tests` runs the API and local UDP
switcher tests. `node --test tests/display.test.js` checks overlay timing.
