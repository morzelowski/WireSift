# WireSift

WireSift is a native desktop workspace for capturing and inspecting authorized diagnostic traffic. The first prototype records HTTP/1.1 exchanges with a local service in a searchable, persistent project.

## Run from source

Install Python 3.12 with Tcl/Tk support. On Linux, install the distribution's matching Tk package and use an active graphical session. On macOS and Windows, choose a Python distribution that includes Tk. Check the runtime with `python3 -m tkinter` (or `py -3.12 -m tkinter` on Windows).

From the repository root:

```sh
python3 -m wiresift
```

Open an existing project directly with `python3 -m wiresift path/to/project.wiresift`.

## Capture a synthetic exchange

1. On a local test machine, run `python3 -m http.server 8000 --bind 127.0.0.1 --directory tests`.
2. Open WireSift, select **New Project**, and choose a new `.wiresift` file.
3. Enter `http://127.0.0.1:8000` under **Local HTTP origin** and select **Start Capture**.
4. Use the displayed loopback port in the next command. Replace `PORT` with that number.

   ```sh
   curl --noproxy "" --proxy http://127.0.0.1:PORT http://127.0.0.1:8000/test_l10n.py
   ```

5. Select the exchange to read the request and response. Close WireSift, restart it, then use **Open Project** and search for `test_l10n.py`.

The listener forwards to exactly one configured loopback origin. The HTTP view records forwarded headers and bounded body previews. A project may contain sensitive local traffic. Store it in a private location and copy it only after closing the application.

## Verify

```sh
python3 -m unittest discover -s tests -v
python3 -m tests.gui_smoke
```

The desktop smoke needs a graphical display. On headless Linux with Xvfb installed, run `xvfb-run -a python3 -m tests.gui_smoke`.

The current verification and the next task are in [HANDOFF.md](HANDOFF.md).
