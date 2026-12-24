# langchain-math-langflow-affected

- Advisory: https://osv.dev/vulnerability/GHSA-fprp-p869-w6q2
- Repo: https://github.com/langflow-ai/langflow at commit `1f095cc056628cc6c30b315a493a790fef614bab`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2023-29374 not listed (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. LangChain's `LLMMathChain` asks the language model for Python code and runs it. Whoever
writes the question can therefore make the server run their code. Langflow offers this chain to its
users: it is on the list in `config.yaml`, and the code loads any chain on the list by its name.

## Real fix
The maintainers moved to langchain 0.0.152 in v0.0.61.

## Doubts
The advisory names 0.0.131 as the last affected version, but LangChain's own code still runs the
model's Python in 0.0.141; it is gone in 0.0.142. Langflow at this commit has other ways to run code,
such as `PythonREPLTool`; they are features and not this advisory. The program listens on the own
computer by default, and the Docker files open it to the network. The twin does not see a class that
is loaded by name, so line 120 was added to `repo.json` by hand, with `langchain.chains` as symbol.

## Lines
- `poetry.lock:1644` sha256 18891a3e0d789d5abc2cc4e1da534b8877f849fbd970e4f2a8389da523249b91 ([open](https://github.com/langflow-ai/langflow/blob/1f095cc056628cc6c30b315a493a790fef614bab/poetry.lock#L1644))
- `src/backend/langflow/config.yaml:3` sha256 88f114e712e11a6fa02ccbbd28e9d9ec184ff6a20f02812f04dbca7ef5c4f715 ([open](https://github.com/langflow-ai/langflow/blob/1f095cc056628cc6c30b315a493a790fef614bab/src/backend/langflow/config.yaml#L3))
- `src/backend/langflow/interface/importing/utils.py:120` sha256 f31e2b7a75f5bc25954c92bdb4e2ae63541475c13609f671f3ae9d07cf9343bd ([open](https://github.com/langflow-ai/langflow/blob/1f095cc056628cc6c30b315a493a790fef614bab/src/backend/langflow/interface/importing/utils.py#L120))
- `src/backend/langflow/interface/loading.py:35` sha256 313199c14055bc2cd5173f6ccf57fa0f7593d2b86c55887958c360b721266cff ([open](https://github.com/langflow-ai/langflow/blob/1f095cc056628cc6c30b315a493a790fef614bab/src/backend/langflow/interface/loading.py#L35))
- `docker-compose.yml:12` sha256 109ba89e2802b8cff2fcba6963af9ed81aa6149f81c71c895c2ecfd8dbd54e9e ([open](https://github.com/langflow-ai/langflow/blob/1f095cc056628cc6c30b315a493a790fef614bab/docker-compose.yml#L12))
