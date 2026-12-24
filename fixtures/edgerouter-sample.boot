/* EdgeOS / VyOS synthetic config.boot sample */
firewall {
    group {
        address-group ADMIN_HOSTS {
            address 10.30.10.5
            address 10.30.10.6
            description "Approved management workstations"
        }
        network-group RFC1918 {
            network 10.0.0.0/8
            network 172.16.0.0/12
            network 192.168.0.0/16
            description "Private IPv4 ranges"
        }
        port-group WEB_PORTS {
            port 80
            port 443
            description "HTTP and HTTPS"
        }
    }
    name WAN_IN {
        default-action drop
        description "WAN to internal"
        rule 10 {
            action accept
            description "Allow established/related"
            state {
                established enable
                related enable
            }
        }
        rule 20 {
            action accept
            description "Allow HTTPS to DMZ App"
            destination {
                address 10.30.30.20
                port 443
            }
            log enable
            protocol tcp
        }
        rule 30 {
            action drop
            description "Drop invalid state"
            log enable
            state {
                invalid enable
            }
        }
    }
    name IOT_IN {
        default-action drop
        description "IoT VLAN ingress"
        rule 5 {
            action accept
            description "Allow established/related"
            state {
                established enable
                related enable
            }
        }
        rule 10 {
            action accept
            description "Allow IoT DNS"
            destination {
                address 10.30.10.53
                port 53
            }
            protocol tcp_udp
        }
        rule 20 {
            action drop
            description "Block IoT lateral to RFC1918"
            destination {
                group {
                    network-group RFC1918
                }
            }
            log enable
            protocol all
        }
        rule 100 {
            action accept
            description "Allow IoT Web Egress"
            destination {
                group {
                    port-group WEB_PORTS
                }
            }
            protocol tcp
        }
    }
    name LAN_IN {
        default-action accept
        description "Corporate LAN ingress"
        rule 10 {
            action accept
            description "Allow Admins to DMZ SSH"
            destination {
                address 10.30.30.0/24
                port 22
            }
            protocol tcp
            source {
                group {
                    address-group ADMIN_HOSTS
                }
            }
        }
    }
}
interfaces {
    ethernet eth0 {
        address 192.0.2.10/24
        description "WAN"
        firewall {
            in {
                name WAN_IN
            }
        }
    }
    ethernet eth1 {
        address 10.30.10.1/24
        description "LAN"
        firewall {
            in {
                name LAN_IN
            }
        }
        vif 30 {
            address 10.30.30.1/24
            description "DMZ"
        }
        vif 40 {
            address 10.30.40.1/24
            description "IOT"
            firewall {
                in {
                    name IOT_IN
                }
            }
        }
    }
}
service {
    dhcp-server {
        shared-network-name LAN {
            subnet 10.30.10.0/24 {
                domain-name edge.local
                static-mapping admin-pc {
                    ip-address 10.30.10.5
                    mac-address 02:00:5e:30:10:05
                }
                static-mapping dns-srv {
                    ip-address 10.30.10.53
                    mac-address 02:00:5e:30:10:53
                }
            }
        }
        shared-network-name DMZ {
            subnet 10.30.30.0/24 {
                domain-name dmz.edge.local
                static-mapping app-proxy {
                    ip-address 10.30.30.20
                    mac-address 02:00:5e:30:30:20
                }
            }
        }
    }
    nat {
        rule 10 {
            description "DNAT HTTPS to app-proxy"
            destination {
                port 443
            }
            inbound-interface eth0
            inside-address {
                address 10.30.30.20
                port 443
            }
            protocol tcp
            type destination
        }
        rule 5000 {
            description "Masquerade LAN to WAN"
            outbound-interface eth0
            type masquerade
        }
    }
}
system {
    host-name edgerouter-hq
}
