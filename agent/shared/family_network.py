import ipaddress


TAILSCALE = ipaddress.IPv4Network("100.64.0.0/10")


def family_address(address):
    return address.version == 4 and (address.is_private or address in TAILSCALE)
