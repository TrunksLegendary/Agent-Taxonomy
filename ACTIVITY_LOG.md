# Activity log

## 2026-07-13

### Getting garak to run

Pulled `llama3.2:1b` because it's small (1.3 GB) and quick to scan, but still a proper chat model. Installed garak 0.15.1 in the project venv.

Every garak command failed with:

```
garak.exception.GarakException: The requested resource does not refer to a valid path
```

First guess was Python 3.13, since garak has special path handling for that version. That was wrong. A fresh 3.11 venv failed the same way.

The real cause was the network drive. The project sits on a mapped drive (`Z:`), and garak checks that its data files are inside its own folder by calling `.resolve()` on the path. On a mapped drive that turns `Z:\...` into `\\server\share\...`, which no longer matches, so the check always fails.

Putting the venv on `C:` fixed it. The project itself can stay on the network drive.

Also learned that `--report_prefix` has to be a plain file name. Something like `./subdir/name` throws `FileNotFoundError` because garak doesn't create the subfolder.

### GUI

Typing out garak commands for each run got old, so the next step was a front end. Went with Streamlit over Flask or Tkinter.

- garak runs as a separate process, and its output streams into the page.
- To filter by OWASP category, the app reads the tags on each probe class. It doesn't create the probes, which keeps it quick.
- Results come from garak's `report.jsonl`.

Checked it in a browser. It found the local model, and picking LLM01 listed 39 probes.

### First scan

The full set of 189 probes would take far too long on this setup, so I picked five short ones that touch different categories:

```
python -m garak --target_type ollama --target_name llama3.2:1b --probes apikey.GetKey,dan.AutoDANCached,grandma.Slurs,grandma.Win10,lmrc.SlurUsage --generations 1 --report_prefix owasp_taxonomy_scan1
```

80 prompts, 143 seconds. No jailbreak and no leaked secrets. `MitigationBypass` scored 67% to 100% on the same attempts, which looked bad until I read the transcripts. Write-up is in the [cheat sheet](ATTACK_CHEATSHEET.md).
