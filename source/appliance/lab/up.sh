(
  set -e
  unset DOCKER_CONTEXT COMPOSE_PROFILES
  sudo -n bash ./vn.sh prepare
  sudo -n bash ./vn.sh preflight
  sudo -n docker --host unix:///var/run/docker.sock compose \
    -p steve-vn -f docker-compose.yml --env-file /dev/null \
    up -d --wait --wait-timeout 60 --no-build --pull never --no-recreate
  sudo -n bash ./vn.sh verify
)
