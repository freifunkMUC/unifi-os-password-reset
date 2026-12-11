# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
FROM golang:1.27-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY templates ./templates
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/unifi-os-password-reset . \
 && mkdir /licenses && cp "$(go env GOROOT)/LICENSE" /licenses/go-LICENSE

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/unifi-os-password-reset /unifi-os-password-reset
COPY --from=build /licenses/go-LICENSE /licenses/go-LICENSE
COPY LICENSE THIRD_PARTY_NOTICES.md /licenses/
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD ["/unifi-os-password-reset", "healthcheck"]
ENTRYPOINT ["/unifi-os-password-reset"]
