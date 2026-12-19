.PHONY: up-offline up-online stop check clean require-rootless

require-rootless:
	@docker info -f '{{json .SecurityOptions}}' | grep -q 'name=rootless' || { echo 'ERROR: Docker no está en modo rootless; el UID 0 del contenedor sería root del host. Abortando.'; exit 1; }

up-offline: require-rootless
	docker compose up -d --force-recreate

up-online: require-rootless
	docker compose -f docker-compose.yml -f docker-compose.online.yml up -d --force-recreate

stop:
	docker compose down

check:
	docker exec sys-orchestrator-worker-1 sh -c "id && which python3 tshark fls jq rg && (curl -s --max-time 3 https://1.1.1.1 >/dev/null && echo 'RED: ONLINE' || echo 'RED: OFFLINE')"

clean:
	@echo "ADVERTENCIA: esto borra todo ./workspace/ (mueve antes lo que quieras conservar)."
	@read -p "¿Confirmar borrado de ./workspace/*? [s/N] " ans && [ "$$ans" = "s" ] && find ./workspace -mindepth 1 -delete
