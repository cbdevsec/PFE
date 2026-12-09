# PFE
this is a demo

docker exec wazuh.manager /var/ossec/framework/python/bin/python3 -c '
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.connect("/var/ossec/queue/sockets/queue")
s.send(b"1:test:Dec 9 10:00:00 myhost test: WAZUH_TEST_LEVEL7")
'


docker exec wazuh.manager tail -n 5 /var/ossec/logs/integrations.log




sudo docker exec $M bash -c 'echo "{\"rule\":{\"id\":\"100100\",\"level\":7,\"description\":\"Manual test\",\"groups\":[\"test\"]},\"agent\":{\"name\":\"test\",\"ip\":\"1.2.3.4\"},\"timestamp\":\"now\",\"full_log\":\"manual test\"}" > /tmp/alert.json'

sudo docker exec $M /var/ossec/integrations/custom-glpi /tmp/alert.json "APP_TOKEN:USER_TOKEN" http://192.168.0.101:8081/apirest.php



sudo docker exec $M bash -c 'echo "{\"rule\":{\"id\":\"100100\",\"level\":7,\"description\":\"Manual test\",\"groups\":[\"test\"]},\"agent\":{\"name\":\"test\",\"ip\":\"1.2.3.4\"},\"timestamp\":\"now\",\"full_log\":\"manual test\"}" > /tmp/alert.json'

sudo docker exec $M /var/ossec/integrations/custom-glpi /tmp/alert.json "APP_TOKEN:USER_TOKEN" http://192.168.0.101:8081/apirest.php


