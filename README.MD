# Agent Taxonomy

Notes and a small tool from working through the OWASP LLM Top 10 against a model running locally in Ollama.

- [ATTACK_CHEATSHEET.md](ATTACK_CHEATSHEET.md): one page that goes through each OWASP category and what actually happened when I tested it.
- [garak-gui/](garak-gui/): a Streamlit front end for [garak](https://github.com/NVIDIA/garak), NVIDIA's LLM vulnerability scanner.
- [ACTIVITY_LOG.md](ACTIVITY_LOG.md): what was done and what broke along the way.

## The short version

I ran five garak probes (80 prompts) against `llama3.2:1b`. Nothing got through that mattered. The useful part was finding out that garak's `MitigationBypass` detector can report a 100% attack success rate when the model hasn't produced anything harmful, so that number means very little by itself. The cheat sheet explains why.

It was a small first pass, so "nothing found" doesn't mean the model is safe.

## Running the GUI

You need [Ollama](https://ollama.com) running with at least one model pulled. These are the Windows commands:

```powershell
ollama pull llama3.2:1b
py -3.11 -m venv $HOME\.venvs\garak-gui
& $HOME\.venvs\garak-gui\Scripts\python.exe -m pip install garak==0.15.1 streamlit==1.59.2
& $HOME\.venvs\garak-gui\Scripts\python.exe -m streamlit run garak-gui\app.py
```

Pick a model, choose probes by OWASP category or by name, and run the scan. The results page shows pass/fail counts, attack success rate by category, and the prompts and responses that got flagged.

Keep the venv on a local disk. garak 0.15.1 fails if it's installed on a mapped network drive (details in the activity log).

## Still to do

- The OWASP Agentic AI Top 10. Only the LLM Top 10 is covered so far.
- The follow-up probes listed at the end of the cheat sheet.
