# Upgrading to CIPHER-X v2 from your VS Code installation

## Easiest: run a fresh copy

1. In the old terminal, press **Ctrl+C** to stop the old server.
2. Keep the old project folder as a backup. Extract the updated ZIP into a **different folder**.
3. In VS Code choose **File → Open Folder** and open the new inner `cipher-x` folder.
4. Right-click that folder → **Open in Integrated Terminal**.
5. Run:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

6. Open **http://127.0.0.1:5000** and press **Ctrl+F5** to reload the updated scripts/styles.
7. Choose **Security experiments → Learn step by step → Try to recover the message**.

There is no need to activate the virtual environment, so PowerShell activation-policy issues are avoided.

## If you want to keep old fictional orders

Before starting the **new** app for the first time, copy the **entire contents** of the old `cipher-x/instance/` folder into the new `cipher-x/instance/` folder. Keep a backup first. Do not copy `.venv` between folders.

The app adds new database columns without deleting orders. Old records are labeled **legacy** and use their original studio keys. New records use server-managed keys, HMAC record authentication and keyed content references.

Never delete or overwrite `instance/order-secrets.json` after creating v2 orders. Losing it prevents recovery of those orders. The ZIP contains no instance secrets or database.

## What changed

- New illustrated security-lab header and three guided activities.
- Circular meters for character and letter recovery; linear meters for comparison recovery and search coverage.
- Actual multi-letter Vigenère frequency attack with known key length.
- Candidate-key replay with next/previous/auto controls; clearly separated from computation timing.
- Original/recovered character comparison and a partial-recovery sample.
- Balanced tiny-domain comparison; ambiguity is explicit, not a lucky tie-break.
- Mode-specific studio controls, real stage labels, weak-key explanations and stale-result notices.
- Server-managed shop encryption, administrator mode settings, keyed record checks and legacy migration.
- Exact file comparison against a trusted original.
- Validation fixes for malformed request bodies, keys, text, cart entries and missing report mode.
- Reformatted Python and additional regression tests.

The interface does not claim a security-strength percentage. Recovery and search percentages describe the particular experiment only.
