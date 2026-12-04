#!/bin/sh
# Builds and tests cc-external-auth.jar with JDK 8 (the IdP runs on Java 8) and copies it to
# ../files/, where the cc-cmd role deploys it from. Needs Docker; nothing else on the host.
#
#   ./build.sh            build, test and copy the jar
#   ./build.sh test       only build and test
set -eu
cd "$(dirname "$0")"
rm -rf .lib && mkdir .lib && unzip -q ../files/lib.zip -d .lib
docker run --rm -u "$(id -u):$(id -g)" -e MAVEN_CONFIG=/tmp/.m2 \
  -v "$PWD":/src -v "${HOME}/.m2":/tmp/.m2 -w /src \
  maven:3.9-eclipse-temurin-8@sha256:0f402712b7a469189cfea5ec69cdcadcb32b22aaf1ea62777ab925c3d8470175 mvn -B -q -s .mvn/settings.xml -Duser.home=/tmp -Dmaven.repo.local=/tmp/.m2/repository verify
if [ "${1:-}" != "test" ]; then
  cp target/cc-external-auth.jar ../files/cc-external-auth.jar
  sha256sum ../files/cc-external-auth.jar
fi
