PY ?= .venv/bin/python
AR ?= .venv/bin/agentreach

.PHONY: install test demo lab-up lab-attack lab-collect lab-down

install:
	python3 -m venv .venv && .venv/bin/pip install -e ".[dev,agent]" pySigma

test:
	$(PY) -m pytest -q

demo:            ## full story offline, no AWS account
	$(AR) demo --out-dir out/demo

# ---- live lab: a SANDBOX AWS account only ----
lab-up:
	terraform -chdir=lab/terraform init && terraform -chdir=lab/terraform apply

lab-attack:      ## needs: eval "$$(terraform -chdir=lab/terraform output -raw agent_env)"
	$(PY) -m lab.agent.run --llm bedrock

lab-collect:
	$(AR) collect -o out/live/snapshot.json && \
	$(AR) analyze -s out/live/snapshot.json -m lab/agentreach.yaml -o out/live/report

lab-down:
	terraform -chdir=lab/terraform destroy
