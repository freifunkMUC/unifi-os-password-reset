# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
FROM golang:1.27-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY templates ./templates
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/unifi-os-password-reset . \
 && mkdir /licenses && cp "$(go env GOROOT)/LICENSE" /licenses/go-LICENSE

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/unifi-os-password-reset /unifi-os-password-reset
COPY --from=build /licenses/go-LICENSE /licenses/go-LICENSE
COPY LICENSE THIRD_PARTY_NOTICES.md /licenses/
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD ["/unifi-os-password-reset", "healthcheck"]
ENTRYPOINT ["/unifi-os-password-reset"]
