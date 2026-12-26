# `scripts/media_flow_e2e.py`: media tool jobs with real programs

Starts the real gateway, the real Go node and a real `nexus-runtime` on loopback, uploads a recording, runs tool jobs
([media jobs](../features/media-jobs.md#tool-jobs-kind-flow)) and checks what comes back. Nothing is downloaded. It
needs no administrator rights: every port is above 1024 and every file is in a temporary folder that is deleted.

```
python3 scripts/media_flow_e2e.py --runtime PATH --models DIR --recording FILE
```

| Flag | Value | Default | Meaning |
|---|---|---|---|
| `--runtime` | path | required | a built `nexus-runtime` that has `--p2p-media`. **Security:** the script runs this program, so give only one you built or trust. |
| `--models` | folder | required | the runtime's media models. `vits-ljs` gives the voice and `whisper-tiny` the captions; checks for a tool that is not ready are left out. Its folders are made anew in the temporary folder with links to the files. |
| `--recording` | WAV file | required | some seconds of speech |
| `--also` | comma list of `image`, `speech`, `music`, `video` | none | also run these media job kinds. `image` and `video` need a picture model (`sd21-base`) with `vit-nsfw-image` and `distilbert-nsfw-text` (a small clip takes minutes on a CPU); `music` needs `musicgen-small` (licence CC-BY-NC 4.0: non-commercial use). |
| `-h`, `--help` | | | shows the options |

It needs Go and Python 3 on the PATH and reads no environment variable of its own. The programs it starts get a small
environment with a temporary home. Output is one `pass` or `FAIL` line for each check and a total. Exit status: `0` all
passed, `1` a check failed, `2` the gateway did not start (or wrong options). On a failure the end of each program's log
is printed; it can hold file names of the temporary folder but no key.

```sh
# basic
python3 scripts/media_flow_e2e.py --runtime ../nexus-engine/target/release/nexus-runtime --models ./models --recording talk.wav
# as an archived run
python3 scripts/history_test.py run --area media-flow --kind e2e --title "Media tool jobs end to end" -- \
  python3 scripts/media_flow_e2e.py --runtime RUNTIME --models MODELS --recording talk.wav
```
