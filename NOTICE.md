# Notice

layaVsArtex is an unofficial, defensive research demo. It is not affiliated with or endorsed by Microsoft, ConvAI Innovations, Hugging Face, Answer.AI, LightOn, the MLC team, Alibaba (Qwen), Meta (Llama), GitHub or the Cytoscape Consortium. It contains no attack tooling: the "attacker" is a scripted replay of synthetic log events.

## This project

The replay engine, planner, evidence workers, typed-decision schema, gate, scenarios and pages in this repository are Copyright 2026 vishalmysore and licensed under the Apache License, Version 2.0 (see `LICENSE`).

## Data

All scenarios are synthetic. Users live in `corp.example` (cloud tab) and `insure.example` (insurance tab); policyholder data, claims stores, brokers and tickets are made up; addresses come from the RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24); apps, vaults, repositories and tickets are made up. The shape of the attack chain (password spray at machine speed, a foothold without MFA, Graph reconnaissance, a client secret found in code, Key Vault reads, a new app credential, a self-assigned admin role) follows Microsoft's public write-up of ARTEX-driven intrusions (Microsoft Security Blog, 25 November 2026). Entra error codes (50126, 50053, 50034, 50057, 50076, 53003, 7000112, 7000215, 7000222) and MITRE ATT&CK technique ids are used as public reference identifiers. `web/recorded.json` holds answers recorded from the models below so the page can replay before anything is downloaded.

## System 1: the Laya model

The page loads [`VishalMysore/layaForWebTrained`](https://huggingface.co/VishalMysore/layaForWebTrained) at runtime. That is a modified derivative of [`convaiinnovations/laya-typed-decisions`](https://huggingface.co/convaiinnovations/laya-typed-decisions) (Copyright ConvAI Innovations, Apache-2.0), exported to ONNX and quantized by the [layaForWeb](https://github.com/vishalmysore/layaForWeb) project. Laya is built on ModernBERT-large by Answer.AI and LightOn (Apache-2.0). The model files are not part of this repository.

`web/laya-core.js` and `web/model.js` are copied unchanged from [layaAgent](https://github.com/vishalmysore/layaAgent) (which took them from layaForWeb). `laya-core.js` is a JavaScript port of `laya/common.py` (`build_sequence`) and `laya/agent.py` (`system_one`) from https://github.com/NandhaKishorM/laya (Apache-2.0).

## System 2: WebLLM models

System 2 models are downloaded at runtime by WebLLM from the MLC model repositories on Hugging Face and are not part of this repository: Qwen2.5 Instruct 0.5B / 1.5B (Apache-2.0, Alibaba Cloud), Llama 3.2 1B Instruct (Llama 3.2 Community License, Meta; "Built with Llama").

## Third-party software shipped with the page (`vendor/`)

- **ONNX Runtime Web** (`onnxruntime-web` 1.30.0): Copyright (c) Microsoft Corporation, MIT License. `licenses/onnxruntime-LICENSE.txt`, `licenses/onnxruntime-ThirdPartyNotices.txt`.
- **Tokenizers.js** (`@huggingface/tokenizers` 0.2.0): Hugging Face, Apache License 2.0. `licenses/tokenizers.js-LICENSE.txt`.
- **Cytoscape.js** (`cytoscape` 3.34.3): Copyright (c) The Cytoscape Consortium, MIT License. `licenses/cytoscape-LICENSE.txt`.
- **WebLLM** (`@mlc-ai/web-llm` 0.2.79): MLC, Apache License 2.0. `licenses/web-llm-LICENSE.txt`.
