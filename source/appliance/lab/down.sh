env -u DOCKER_CONTEXT -u COMPOSE_PROFILES sudo -n docker --host unix:///var/run/docker.sock compose \
  -p steve-vn -f docker-compose.yml --env-file /dev/null --profile blue down -v --remove-orphans
