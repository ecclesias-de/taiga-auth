# taiga-auth: lab targets (see docs/status.md, deploy/lab/)
LAB := cd deploy/lab && docker compose --env-file .env.lab

.PHONY: images lab-env lab-reload lab-up lab-seed lab-test lab-test-matrix lab-unit lab-down lab-ps

images:            ## build Taiga base image (pinned commit) and plugin images
	./deploy/build-images.sh

lab-env:           ## create deploy/lab/.env.lab with random values (once; not in the repo)
	./deploy/lab/bootstrap/env.sh

lab-up: lab-env    ## start in stages (Taiga, then Tine A, then Tine B), so memory peaks don't stack up
	$(LAB) up -d taiga-gateway taiga-async mailpit mock-idp
	./deploy/lab/bootstrap/wait-taiga.sh
	$(LAB) up -d tine-a-web
	./deploy/lab/bootstrap/wait.sh tine-a.test
	$(LAB) up -d tine-b-web
	./deploy/lab/bootstrap/wait.sh tine-b.test

lab-reload: images ## build images, recreate Taiga containers, restart gateway (nginx caches IPs)
	$(LAB) up -d --force-recreate taiga-back taiga-async taiga-front
	./deploy/lab/bootstrap/wait-taiga.sh

lab-seed:          ## bootstrap Tine A/B and Taiga (idempotent)
	./deploy/lab/bootstrap/tine.sh
	./deploy/lab/bootstrap/taiga.sh

lab-unit:          ## pytest of the plugins in the taiga-back container
	./deploy/lab/bootstrap/unit.sh

lab-test: lab-unit ## unit tests plus E2E (Playwright in the lab network)
	$(LAB) --profile test run --rm e2e pytest -q -p no:cacheprovider tests

lab-test-matrix:   ## E2E with every plugin combination (recreates the Taiga containers per combination)
	./deploy/lab/bootstrap/e2e-matrix.sh

lab-ps:
	$(LAB) ps

lab-down:          ## stop everything, including volumes
	$(LAB) --profile test down -v --remove-orphans
