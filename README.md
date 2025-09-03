## Keycloak mapper plugin demo

1. Configure Samba AD
    ```bash
    docker exec -it samba-ad sh
    samba-tool user create testuser Passw0rd!
    samba-tool group add testgroup
    samba-tool group addmembers testgroup testuser
    samba-tool user list --full-dn
    samba-tool user setpassword Administrator

    samba-tool group add testgroup2
    samba-tool group addmembers testgroup2 testuser
    ```
2. Access Keycloak Admin Console:
    * URL: http://localhost:8080
        * Username: admin
        * Password: admin
    * Check user federation and import users and groups
3. Access Demo App
    * URL: http://localhost:5000
        * username: testuser
        * password: Passw0rd!