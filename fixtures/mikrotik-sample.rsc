# RouterOS 7.16 synthetic branch export
# All addresses use RFC 1918 and RFC 5737 documentation ranges
/system identity
set name=mikrotik-branch-gw

/interface bridge
add name=bridge1

/interface vlan
add interface=bridge1 name=vlan10-corp vlan-id=10
add interface=bridge1 name=vlan20-srv vlan-id=20
add interface=bridge1 name=vlan40-iot vlan-id=40

/interface list
add name=WAN
add name=LAN

/interface list member
add interface=ether1 list=WAN
add interface=vlan10-corp list=LAN
add interface=vlan20-srv list=LAN
add interface=vlan40-iot list=LAN

/ip address
add address=203.0.113.10/24 interface=ether1
add address=10.20.10.1/24 interface=vlan10-corp
add address=10.20.20.1/24 interface=vlan20-srv
add address=10.20.40.1/24 interface=vlan40-iot

/ip firewall address-list
add address=10.0.0.0/8 list=RFC1918
add address=172.16.0.0/12 list=RFC1918
add address=192.168.0.0/16 list=RFC1918
add address=10.20.10.50 list=AdminHosts
add address=10.20.10.51 list=AdminHosts
add address=198.51.100.99 disabled=yes list=AdminHosts

/ip firewall filter
add action=fasttrack-connection chain=forward comment="defconf: fasttrack" \
    connection-state=established,related
add action=accept chain=forward comment="defconf: accept established,related" \
    connection-state=established,related
add action=accept chain=input comment="Allow Admin SSH & WinBox" \
    in-interface=vlan10-corp protocol=tcp dst-port=22,8291 \
    src-address-list=AdminHosts log=yes
add action=drop chain=input comment="Drop WAN to Router Input" \
    in-interface-list=WAN log=yes
add action=accept chain=forward comment="Allow External HTTPS to Web Server" \
    dst-address=10.20.20.10 dst-port=443 in-interface-list=WAN \
    protocol=tcp log=yes
add action=accept chain=forward comment="Allow IoT DNS to Server" \
    dst-address=10.20.20.53 dst-port=53 in-interface=vlan40-iot \
    protocol=udp
add action=drop chain=forward comment="Block IoT to RFC1918 # isolate" \
    dst-address-list=RFC1918 in-interface=vlan40-iot log=yes
add action=accept chain=forward comment="Allow IoT HTTPS Egress" \
    dst-port=443 in-interface=vlan40-iot out-interface-list=WAN \
    protocol=tcp
add action=accept chain=forward comment="Allow Corp to Servers" \
    dst-address=10.20.20.0/24 in-interface=vlan10-corp
add action=accept chain=forward comment="Allow Corp Internet" \
    in-interface=vlan10-corp out-interface-list=WAN
add action=drop chain=forward comment="Drop all else from WAN" \
    in-interface-list=WAN log=yes

/ip firewall nat
add action=masquerade chain=srcnat comment="WAN Masquerade" \
    out-interface-list=WAN
add action=dst-nat chain=dstnat comment="Port Forward HTTPS to web01" \
    dst-port=443 in-interface-list=WAN protocol=tcp \
    to-addresses=10.20.20.10 to-ports=443

/ip dhcp-server lease
add address=10.20.20.10 mac-address=02:00:5E:20:20:10 host-name=web01 comment="Branch Web Reverse Proxy"
add address=10.20.20.53 mac-address=02:00:5E:20:20:53 host-name=dns01 comment="Branch DNS Resolver"
add address=10.20.10.50 mac-address=02:00:5E:20:10:50 host-name=admin-ws01 comment="NetOps Workstation"
