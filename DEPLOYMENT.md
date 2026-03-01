# VulnerableShop Deployment Guide

## ⚠️ CRITICAL SECURITY WARNING ⚠️
**This application is INTENTIONALLY VULNERABLE and contains severe security flaws. ONLY deploy in isolated, controlled environments for security testing and training purposes.**

## Deployment Options

### Option 1: Local Development (Recommended for Testing)

#### Prerequisites
- .NET 7.0 SDK or later
- SQL Server LocalDB or SQL Server Express
- Git

#### Steps

1. **Clone the repository**
```bash
git clone https://github.com/gmrvh/vulnerable_net.git
cd vulnerable_net
```

2. **Configure Database Connection**
Edit `VulnerableShop.Web/appsettings.json`:
```json
"ConnectionStrings": {
  "DefaultConnection": "Server=(localdb)\\mssqllocaldb;Database=VulnerableShop;Trusted_Connection=True;MultipleActiveResultSets=true"
}
```

3. **Install Entity Framework Tools**
```bash
dotnet tool install --global dotnet-ef
```

4. **Create Database Migrations**
```bash
cd VulnerableShop.Web
dotnet ef migrations add InitialCreate
dotnet ef database update
```

5. **Build and Run**
```bash
dotnet build
dotnet run --urls=http://localhost:5000
```

6. **Access the Application**
- Web UI: http://localhost:5000
- API: http://localhost:5000/api/
- Admin Panel: http://localhost:5000/admin (admin/admin123)

---

### Option 2: Docker Deployment (Isolated Environment)

#### Prerequisites
- Docker Desktop
- Docker Compose

#### Docker Setup Files

1. **Create Dockerfile** in project root:
```dockerfile
# Dockerfile
FROM mcr.microsoft.com/dotnet/aspnet:7.0 AS base
WORKDIR /app
EXPOSE 80
EXPOSE 443

FROM mcr.microsoft.com/dotnet/sdk:7.0 AS build
WORKDIR /src
COPY ["VulnerableShop.Web/VulnerableShop.Web.csproj", "VulnerableShop.Web/"]
COPY ["VulnerableShop.Core/VulnerableShop.Core.csproj", "VulnerableShop.Core/"]
COPY ["VulnerableShop.Data/VulnerableShop.Data.csproj", "VulnerableShop.Data/"]
RUN dotnet restore "VulnerableShop.Web/VulnerableShop.Web.csproj"
COPY . .
WORKDIR "/src/VulnerableShop.Web"
RUN dotnet build "VulnerableShop.Web.csproj" -c Release -o /app/build

FROM build AS publish
RUN dotnet publish "VulnerableShop.Web.csproj" -c Release -o /app/publish

FROM base AS final
WORKDIR /app
COPY --from=publish /app/publish .
ENTRYPOINT ["dotnet", "VulnerableShop.Web.dll"]
```

2. **Create docker-compose.yml**:
```yaml
version: '3.8'

services:
  vulnerableshop:
    build: .
    container_name: vulnerableshop
    environment:
      - ASPNETCORE_ENVIRONMENT=Development
      - ConnectionStrings__DefaultConnection=Server=db;Database=VulnerableShop;User=sa;Password=Your_password123;TrustServerCertificate=True
    ports:
      - "8080:80"
    depends_on:
      - db
    networks:
      - vulnerable_network

  db:
    image: mcr.microsoft.com/mssql/server:2022-latest
    container_name: vulnerableshop_db
    environment:
      - ACCEPT_EULA=Y
      - SA_PASSWORD=Your_password123
      - MSSQL_PID=Express
    ports:
      - "1433:1433"
    volumes:
      - sqldata:/var/opt/mssql
    networks:
      - vulnerable_network

volumes:
  sqldata:

networks:
  vulnerable_network:
    driver: bridge
    ipam:
      config:
        - subnet: 172.28.0.0/16
```

3. **Build and Run with Docker**
```bash
docker-compose up --build
```

4. **Access the Application**
- http://localhost:8080

---

### Option 3: Azure Deployment (Training Lab)

⚠️ **WARNING: Only deploy to a secured, isolated Azure subscription used exclusively for security testing.**

#### Prerequisites
- Azure CLI
- Azure Subscription (separate from production)
- Resource Group for vulnerable apps

#### Deployment Steps

1. **Create Azure Resources**
```bash
# Login to Azure
az login

# Create Resource Group (use isolated subscription)
az group create --name rg-vulnerableapp-lab --location eastus

# Create App Service Plan
az appservice plan create \
  --name asp-vulnerable-lab \
  --resource-group rg-vulnerableapp-lab \
  --sku B1 \
  --is-linux

# Create Web App
az webapp create \
  --name vulnerableshop-lab-$RANDOM \
  --resource-group rg-vulnerableapp-lab \
  --plan asp-vulnerable-lab \
  --runtime "DOTNET|7.0"

# Create SQL Database
az sql server create \
  --name sql-vulnerable-lab-$RANDOM \
  --resource-group rg-vulnerableapp-lab \
  --admin-user sqladmin \
  --admin-password VulnLab2024!

az sql db create \
  --name VulnerableShopDB \
  --server sql-vulnerable-lab-$RANDOM \
  --resource-group rg-vulnerableapp-lab \
  --service-objective Basic
```

2. **Configure Network Isolation**
```bash
# Create NSG with restricted access
az network nsg create \
  --resource-group rg-vulnerableapp-lab \
  --name nsg-vulnerable-lab

# Add rule to only allow your IP
az network nsg rule create \
  --resource-group rg-vulnerableapp-lab \
  --nsg-name nsg-vulnerable-lab \
  --name AllowMyIP \
  --priority 100 \
  --source-address-prefixes <YOUR_IP>/32 \
  --destination-port-ranges 80 443 \
  --access Allow \
  --protocol Tcp
```

3. **Deploy Application**
```bash
# Build for deployment
dotnet publish -c Release -o ./publish

# Zip the publish folder
cd publish
zip -r ../vulnerableshop.zip .
cd ..

# Deploy to Azure
az webapp deployment source config-zip \
  --resource-group rg-vulnerableapp-lab \
  --name <your-app-name> \
  --src vulnerableshop.zip
```

4. **Set Application Settings**
```bash
az webapp config appsettings set \
  --resource-group rg-vulnerableapp-lab \
  --name <your-app-name> \
  --settings \
    ConnectionStrings__DefaultConnection="<your-connection-string>" \
    ASPNETCORE_ENVIRONMENT="Development"
```

---

### Option 4: Virtual Machine Deployment (Isolated Lab)

#### Using VirtualBox/VMware

1. **Create Isolated VM**
- OS: Ubuntu 22.04 or Windows Server 2022
- Network: Host-only adapter (no internet access)
- RAM: 4GB minimum
- Disk: 20GB

2. **Install Prerequisites in VM**
```bash
# For Ubuntu
wget https://dot.net/v1/dotnet-install.sh
chmod +x dotnet-install.sh
./dotnet-install.sh --version 7.0.0

# Install SQL Server
wget -qO- https://packages.microsoft.com/keys/microsoft.asc | sudo apt-key add -
sudo add-apt-repository "$(wget -qO- https://packages.microsoft.com/config/ubuntu/22.04/mssql-server-2022.list)"
sudo apt-get update
sudo apt-get install -y mssql-server
sudo /opt/mssql/bin/mssql-conf setup
```

3. **Deploy Application**
```bash
git clone https://github.com/gmrvh/vulnerable_net.git
cd vulnerable_net
dotnet build
cd VulnerableShop.Web
dotnet run
```

---

### Option 5: Kubernetes Deployment (Advanced Lab)

1. **Create Kubernetes Manifests**

```yaml
# deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: vulnerableshop
  namespace: vulnerable-lab
spec:
  replicas: 1
  selector:
    matchLabels:
      app: vulnerableshop
  template:
    metadata:
      labels:
        app: vulnerableshop
    spec:
      containers:
      - name: vulnerableshop
        image: vulnerableshop:latest
        ports:
        - containerPort: 80
        env:
        - name: ASPNETCORE_ENVIRONMENT
          value: "Development"
        - name: ConnectionStrings__DefaultConnection
          valueFrom:
            secretKeyRef:
              name: db-connection
              key: connectionString
---
apiVersion: v1
kind: Service
metadata:
  name: vulnerableshop-service
  namespace: vulnerable-lab
spec:
  type: LoadBalancer
  ports:
  - port: 80
    targetPort: 80
  selector:
    app: vulnerableshop
```

2. **Create Namespace with Network Policies**
```yaml
# namespace.yaml
apiVersion: v1
kind: Namespace
metadata:
  name: vulnerable-lab
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: isolate-vulnerable-lab
  namespace: vulnerable-lab
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: vulnerableshop
  egress:
  - to:
    - podSelector:
        matchLabels:
          app: database
```

3. **Deploy to Kubernetes**
```bash
kubectl create namespace vulnerable-lab
kubectl apply -f deployment.yaml
kubectl apply -f namespace.yaml
```

---

## Security Considerations

### Network Isolation
- **NEVER expose to public internet**
- Use private networks or VPNs only
- Implement strict firewall rules
- Monitor all access attempts

### Access Control
- Limit access to specific IP addresses
- Use strong passwords for any deployment
- Rotate credentials regularly
- Log all access for audit purposes

### Monitoring
- Monitor for any attempted exploits
- Set up alerts for suspicious activity
- Keep logs of all testing activities
- Regular security scans of host environment

### Data Protection
- Don't use real/production data
- Clear all data after testing
- Use fake/generated data only
- Backup clean states for reset

### Cleanup
After testing, always:
```bash
# Docker
docker-compose down -v

# Azure
az group delete --name rg-vulnerableapp-lab --yes

# Kubernetes
kubectl delete namespace vulnerable-lab

# Local
# Remove database and clean build artifacts
```

---

## Testing the Deployment

### Basic Connectivity Test
```bash
# Test web interface
curl http://localhost:5000

# Test API
curl http://localhost:5000/api/product/list

# Test admin login
curl -X POST http://localhost:5000/api/user/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin123"}'
```

### Verify Vulnerabilities Work
```bash
# Test SQL Injection
curl "http://localhost:5000/api/product/search?q=' OR '1'='1"

# Test XSS
curl "http://localhost:5000/Home/Search?q=<script>alert(1)</script>"
```

---

## Troubleshooting

### Database Connection Issues
1. Check connection string in appsettings.json
2. Ensure SQL Server is running
3. Verify firewall rules
4. Check SQL Server authentication mode

### Build Errors
```bash
# Clear NuGet cache
dotnet nuget locals all --clear

# Restore packages
dotnet restore --force

# Clean and rebuild
dotnet clean
dotnet build --no-cache
```

### Port Already in Use
```bash
# Change port in Program.cs or use different port
dotnet run --urls=http://localhost:5001
```

### Docker Issues
```bash
# Clean Docker resources
docker system prune -a
docker volume prune

# Rebuild without cache
docker-compose build --no-cache
docker-compose up
```

---

## Support

For deployment issues related to the vulnerable application:
- Check the README.md for application-specific details
- Review the exploitation guides in VulnerableShop.Core/Exploitation/README.md
- Remember this is intentionally vulnerable - many "issues" are features!

---

## Legal Disclaimer

This application is for educational and authorized security testing only. Users are responsible for complying with all applicable laws and regulations. Never deploy this application in production or expose it to unauthorized users.

By deploying this application, you acknowledge that:
1. You will only use it in isolated, controlled environments
2. You have permission to perform security testing in your environment
3. You understand the risks of running vulnerable software
4. You will not use this for malicious purposes

---

**Remember: This is a training tool. Keep it isolated, keep it secure, and clean up when done!**