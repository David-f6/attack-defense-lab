FROM alpine:3.24

# iproute2 : le vrai "ip" (pas BusyBox) ; iptables : filtrage + NAT ; tcpdump : debug
RUN apk add --no-cache iproute2 iptables tcpdump

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["sleep", "infinity"]
