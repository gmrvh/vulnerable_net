#!/bin/bash

# Bash Deployment Script for VulnerableShop
# WARNING: This application is intentionally vulnerable - deploy only in isolated environments!

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Default values
MODE="local"
PORT=5000

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --mode)
            MODE="$2"
            shift 2
            ;;
        --port)
            PORT="$2"
            shift 2
            ;;
        --help)
            echo "Usage: ./deploy.sh [--mode local|docker|build] [--port PORT]"
            echo "  --mode    Deployment mode (local, docker, build)"
            echo "  --port    Port for local deployment (default: 5000)"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            echo "Use --help for usage information"
            exit 1
            ;;
    esac
done

echo -e "${YELLOW}=========================================="
echo -e "${CYAN}   VulnerableShop Deployment Script"
echo -e "${YELLOW}==========================================${NC}"
echo ""
echo -e "${RED}WARNING: This application is INTENTIONALLY VULNERABLE!"
echo -e "Only deploy in isolated, controlled environments!${NC}"
echo ""

# Function to check prerequisites
check_prerequisites() {
    echo -e "${GREEN}Checking prerequisites...${NC}"

    # Check .NET SDK
    if command -v dotnet &> /dev/null; then
        DOTNET_VERSION=$(dotnet --version)
        echo -e "${GREEN}✓ .NET SDK found: $DOTNET_VERSION${NC}"
    else
        echo -e "${RED}✗ .NET SDK not found. Please install .NET 7.0 or later."
        echo -e "${YELLOW}  Download from: https://dotnet.microsoft.com/download${NC}"
        exit 1
    fi

    if [ "$MODE" == "docker" ]; then
        # Check Docker
        if command -v docker &> /dev/null; then
            DOCKER_VERSION=$(docker --version)
            echo -e "${GREEN}✓ Docker found: $DOCKER_VERSION${NC}"

            # Check if Docker is running
            if docker ps &> /dev/null; then
                echo -e "${GREEN}✓ Docker is running${NC}"
            else
                echo -e "${RED}✗ Docker is not running. Please start Docker.${NC}"
                exit 1
            fi
        else
            echo -e "${RED}✗ Docker not found."
            echo -e "${YELLOW}  Please install Docker: https://docs.docker.com/get-docker/${NC}"
            exit 1
        fi

        # Check docker-compose
        if command -v docker-compose &> /dev/null; then
            echo -e "${GREEN}✓ docker-compose found${NC}"
        else
            echo -e "${RED}✗ docker-compose not found."
            echo -e "${YELLOW}  Please install docker-compose${NC}"
            exit 1
        fi
    fi
}

# Function to build application
build_application() {
    echo -e "\n${GREEN}Building application...${NC}"

    # Restore packages
    echo -e "${CYAN}Restoring NuGet packages...${NC}"
    dotnet restore
    if [ $? -ne 0 ]; then
        echo -e "${RED}Failed to restore packages${NC}"
        exit 1
    fi

    # Build solution
    echo -e "${CYAN}Building solution...${NC}"
    dotnet build --configuration Release
    if [ $? -ne 0 ]; then
        echo -e "${RED}Build failed${NC}"
        exit 1
    fi

    echo -e "${GREEN}✓ Build completed successfully${NC}"
}

# Function for local deployment
deploy_local() {
    echo -e "\n${GREEN}Deploying locally on port $PORT...${NC}"

    # Create uploads directory if it doesn't exist
    if [ ! -d "./VulnerableShop.Web/uploads" ]; then
        mkdir -p ./VulnerableShop.Web/uploads
        echo -e "${GREEN}✓ Created uploads directory${NC}"
    fi

    # Check if port is already in use
    if lsof -Pi :$PORT -sTCP:LISTEN -t >/dev/null 2>&1; then
        echo -e "${RED}Port $PORT is already in use. Choose a different port or stop the conflicting service.${NC}"
        exit 1
    fi

    echo -e "\n${GREEN}=========================================="
    echo -e "${CYAN}Application starting..."
    echo -e "${YELLOW}URL: http://localhost:$PORT"
    echo -e "${YELLOW}Admin: admin / admin123"
    echo -e "Press Ctrl+C to stop"
    echo -e "${GREEN}==========================================${NC}"

    # Change to web project directory and run
    cd VulnerableShop.Web
    dotnet run --urls="http://localhost:$PORT"
}

# Function for Docker deployment
deploy_docker() {
    echo -e "\n${GREEN}Deploying with Docker...${NC}"

    # Stop existing containers
    echo -e "${CYAN}Stopping existing containers...${NC}"
    docker-compose down 2>/dev/null || true

    # Build and start containers
    echo -e "${CYAN}Building Docker images...${NC}"
    docker-compose build --no-cache

    if [ $? -ne 0 ]; then
        echo -e "${RED}Docker build failed${NC}"
        exit 1
    fi

    echo -e "${CYAN}Starting containers...${NC}"
    docker-compose up -d

    if [ $? -ne 0 ]; then
        echo -e "${RED}Failed to start containers${NC}"
        exit 1
    fi

    # Wait for services to be ready
    echo -e "${CYAN}Waiting for services to start...${NC}"
    sleep 10

    echo -e "\n${GREEN}=========================================="
    echo -e "${GREEN}✓ Deployment successful!"
    echo -e ""
    echo -e "${CYAN}Services:"
    echo -e "${YELLOW}  Web App:  http://localhost:8080"
    echo -e "${YELLOW}  Database: localhost:1433"
    echo -e "${YELLOW}  Adminer:  http://localhost:8081"
    echo -e ""
    echo -e "${CYAN}Credentials:"
    echo -e "${YELLOW}  Admin: admin / admin123"
    echo -e "${YELLOW}  DB: sa / VulnShop2024!"
    echo -e ""
    echo -e "${CYAN}Commands:"
    echo -e "  View logs:  docker-compose logs -f"
    echo -e "  Stop:       docker-compose down"
    echo -e "  Clean:      docker-compose down -v"
    echo -e "${GREEN}==========================================${NC}"
}

# Function to show security warning
show_security_warning() {
    echo -e "\n${RED}⚠️  SECURITY WARNINGS ⚠️"
    echo -e "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo -e "${YELLOW}This application contains:"
    echo -e "  • SQL Injection vulnerabilities"
    echo -e "  • Cross-Site Scripting (XSS)"
    echo -e "  • Remote Code Execution flaws"
    echo -e "  • Authentication bypass"
    echo -e "  • Insecure deserialization"
    echo -e "  • And many more vulnerabilities!"
    echo -e ""
    echo -e "${CYAN}ONLY use in:"
    echo -e "${GREEN}  ✓ Isolated lab environments"
    echo -e "  ✓ Security training scenarios"
    echo -e "  ✓ OSWE exam preparation"
    echo -e ""
    echo -e "${RED}NEVER:"
    echo -e "  ✗ Deploy to production"
    echo -e "  ✗ Expose to the internet"
    echo -e "  ✗ Use with real data"
    echo -e "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

    echo -e "\n${YELLOW}Do you understand and accept these risks? (yes/no)${NC}"
    read -r response
    if [ "$response" != "yes" ]; then
        echo -e "${YELLOW}Deployment cancelled.${NC}"
        exit 0
    fi
}

# Main execution
show_security_warning
check_prerequisites

case $MODE in
    local)
        build_application
        deploy_local
        ;;
    docker)
        deploy_docker
        ;;
    build)
        build_application
        echo -e "\n${GREEN}✓ Build completed. Run with --mode local or docker to deploy.${NC}"
        ;;
    *)
        echo -e "${RED}Invalid mode: $MODE"
        echo -e "${YELLOW}Use --help for usage information${NC}"
        exit 1
        ;;
esac