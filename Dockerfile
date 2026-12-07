FROM node:22-alpine AS ui
WORKDIR /src/web
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY --from=ui /src/web/dist ./internal/assets/ui
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /nikvpn-war ./cmd/nikvpn-war

FROM alpine:3.23
RUN apk add --no-cache ca-certificates openssh-client && addgroup -S nikvpn && adduser -S -G nikvpn nikvpn && mkdir /data && chown nikvpn:nikvpn /data
COPY --from=build /nikvpn-war /usr/local/bin/nikvpn-war
USER nikvpn
WORKDIR /data
EXPOSE 8787
ENTRYPOINT ["nikvpn-war","serve","--listen","0.0.0.0:8787","--data","/data"]
