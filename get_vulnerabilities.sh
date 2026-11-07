#! /bin/bash
get_ip(){
    ip a | grep -A3 wlp3s0: | grep inet | grep -o '[0-9]\+.[0-9]\+.[0-9]\+.[0-9]\+/24'
    return 0
    
}

my_ip=$(get_ip)

sudo nmap -v -sS -sU -sV --script http-title -p T:21,1883,2323,6379,8080,U:53,123,161,1900,5353 --max-rate 100 -oX lab_before.xml "$my_ip"

echo "$my_ip"

