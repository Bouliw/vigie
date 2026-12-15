# The assessment as a static site, served by an unprivileged nginx.
#
#   docker build -f web/Dockerfile -t vigie-web .
#   docker build -f web/Dockerfile --build-arg PACK=path/to/pack -t vigie-web .
#   docker build -f web/Dockerfile --build-arg PACK=path/to/pack.zip -t vigie-web .
#   docker run --rm -p 8080:8080 vigie-web
#
# PACK, a folder or a .zip inside the build context, must hold a pack that Vigie
# reads: if it does not, the build fails rather than make an image without it.
#
# The image holds one HTML page and its headers: the page computes everything in
# the browser, so the container never receives a questionnaire. Put it behind the
# sign-in of your organization (a reverse proxy or the platform it runs on).

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build
ARG PACK=""
ARG PRESET=""
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY .github/requirements/apps.txt ./requirements.txt
RUN pip install --no-cache-dir --require-hashes -r requirements.txt \
 && pip install --no-cache-dir --no-deps .
# A folder's files land in /pack, a .zip lands in /pack under its own name.
COPY ${PACK:-web/no-pack} /pack/
RUN set -eu; \
    set --; \
    if [ -n "$PACK" ]; then \
      zip="/pack/$(basename "$PACK")"; \
      if [ -f "$zip" ] && [ ! -f /pack/vigie-pack.json ]; then set -- --pack "$zip"; \
      else set -- --pack /pack; fi; \
    fi; \
    if [ -n "$PRESET" ]; then set -- "$@" --preset "$PRESET"; fi; \
    vigie web build -o /site "$@"

FROM nginxinc/nginx-unprivileged:1.29-alpine@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6
COPY web/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /site /usr/share/nginx/html
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
