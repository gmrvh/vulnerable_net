# PowerShell Deployment Script for VulnerableShop
# WARNING: This application is intentionally vulnerable - deploy only in isolated environments!

param(
    [Parameter(Mandatory=$false)]
    [ValidateSet("Local", "Docker", "Build")]
    [string]$Mode = "Local",

    [Parameter(Mandatory=$false)]
    [int]$Port = 5000
)

$ErrorActionPreference = "Stop"

Write-Host "==========================================" -ForegroundColor Yellow
Write-Host "   VulnerableShop Deployment Script" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Yellow
Write-Host ""
Write-Host "WARNING: This application is INTENTIONALLY VULNERABLE!" -ForegroundColor Red
Write-Host "Only deploy in isolated, controlled environments!" -ForegroundColor Red
Write-Host ""

function Test-Prerequisites {
    Write-Host "Checking prerequisites..." -ForegroundColor Green

    # Check .NET SDK
    try {
        $dotnetVersion = dotnet --version
        Write-Host "✓ .NET SDK found: $dotnetVersion" -ForegroundColor Green
    }
    catch {
        Write-Host "✗ .NET SDK not found. Please install .NET 7.0 or later." -ForegroundColor Red
        Write-Host "  Download from: https://dotnet.microsoft.com/download" -ForegroundColor Yellow
        exit 1
    }

    if ($Mode -eq "Docker") {
        # Check Docker
        try {
            $dockerVersion = docker --version
            Write-Host "✓ Docker found: $dockerVersion" -ForegroundColor Green

            # Check if Docker is running
            docker ps | Out-Null
            Write-Host "✓ Docker is running" -ForegroundColor Green
        }
        catch {
            Write-Host "✗ Docker not found or not running." -ForegroundColor Red
            Write-Host "  Please install and start Docker Desktop." -ForegroundColor Yellow
            exit 1
        }
    }
}

function Build-Application {
    Write-Host "`nBuilding application..." -ForegroundColor Green

    # Restore packages
    Write-Host "Restoring NuGet packages..." -ForegroundColor Cyan
    dotnet restore
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Failed to restore packages" -ForegroundColor Red
        exit 1
    }

    # Build solution
    Write-Host "Building solution..." -ForegroundColor Cyan
    dotnet build --configuration Release
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Build failed" -ForegroundColor Red
        exit 1
    }

    Write-Host "✓ Build completed successfully" -ForegroundColor Green
}

function Deploy-Local {
    Write-Host "`nDeploying locally on port $Port..." -ForegroundColor Green

    # Create uploads directory if it doesn't exist
    if (!(Test-Path ".\VulnerableShop.Web\uploads")) {
        New-Item -ItemType Directory -Path ".\VulnerableShop.Web\uploads" | Out-Null
        Write-Host "✓ Created uploads directory" -ForegroundColor Green
    }

    # Check if port is already in use
    $tcpConnection = Get-NetTCPConnection -LocalPort $Port -ErrorAction SilentlyContinue
    if ($tcpConnection) {
        Write-Host "Port $Port is already in use. Choose a different port or stop the conflicting service." -ForegroundColor Red
        exit 1
    }

    Write-Host "`n==========================================" -ForegroundColor Green
    Write-Host "Application starting..." -ForegroundColor Cyan
    Write-Host "URL: http://localhost:$Port" -ForegroundColor Yellow
    Write-Host "Admin: admin / admin123" -ForegroundColor Yellow
    Write-Host "Press Ctrl+C to stop" -ForegroundColor Gray
    Write-Host "==========================================" -ForegroundColor Green

    # Change to web project directory and run
    Set-Location VulnerableShop.Web
    dotnet run --urls="http://localhost:$Port"
}

function Deploy-Docker {
    Write-Host "`nDeploying with Docker..." -ForegroundColor Green

    # Stop existing containers
    Write-Host "Stopping existing containers..." -ForegroundColor Cyan
    docker-compose down 2>$null

    # Build and start containers
    Write-Host "Building Docker images..." -ForegroundColor Cyan
    docker-compose build --no-cache

    if ($LASTEXITCODE -ne 0) {
        Write-Host "Docker build failed" -ForegroundColor Red
        exit 1
    }

    Write-Host "Starting containers..." -ForegroundColor Cyan
    docker-compose up -d

    if ($LASTEXITCODE -ne 0) {
        Write-Host "Failed to start containers" -ForegroundColor Red
        exit 1
    }

    Write-Host "`n==========================================" -ForegroundColor Green
    Write-Host "✓ Deployment successful!" -ForegroundColor Green
    Write-Host "" -ForegroundColor Green
    Write-Host "Services:" -ForegroundColor Cyan
    Write-Host "  Web App:  http://localhost:8080" -ForegroundColor Yellow
    Write-Host "  Database: localhost:1433" -ForegroundColor Yellow
    Write-Host "  Adminer:  http://localhost:8081" -ForegroundColor Yellow
    Write-Host "" -ForegroundColor Green
    Write-Host "Credentials:" -ForegroundColor Cyan
    Write-Host "  Admin: admin / admin123" -ForegroundColor Yellow
    Write-Host "  DB: sa / VulnShop2024!" -ForegroundColor Yellow
    Write-Host "" -ForegroundColor Green
    Write-Host "Commands:" -ForegroundColor Cyan
    Write-Host "  View logs:  docker-compose logs -f" -ForegroundColor Gray
    Write-Host "  Stop:       docker-compose down" -ForegroundColor Gray
    Write-Host "  Clean:      docker-compose down -v" -ForegroundColor Gray
    Write-Host "==========================================" -ForegroundColor Green
}

function Show-SecurityWarning {
    Write-Host "`n⚠️  SECURITY WARNINGS ⚠️" -ForegroundColor Red
    Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Red
    Write-Host "This application contains:" -ForegroundColor Yellow
    Write-Host "  • SQL Injection vulnerabilities" -ForegroundColor Yellow
    Write-Host "  • Cross-Site Scripting (XSS)" -ForegroundColor Yellow
    Write-Host "  • Remote Code Execution flaws" -ForegroundColor Yellow
    Write-Host "  • Authentication bypass" -ForegroundColor Yellow
    Write-Host "  • Insecure deserialization" -ForegroundColor Yellow
    Write-Host "  • And many more vulnerabilities!" -ForegroundColor Yellow
    Write-Host "" -ForegroundColor Yellow
    Write-Host "ONLY use in:" -ForegroundColor Cyan
    Write-Host "  ✓ Isolated lab environments" -ForegroundColor Green
    Write-Host "  ✓ Security training scenarios" -ForegroundColor Green
    Write-Host "  ✓ OSWE exam preparation" -ForegroundColor Green
    Write-Host "" -ForegroundColor Yellow
    Write-Host "NEVER:" -ForegroundColor Red
    Write-Host "  ✗ Deploy to production" -ForegroundColor Red
    Write-Host "  ✗ Expose to the internet" -ForegroundColor Red
    Write-Host "  ✗ Use with real data" -ForegroundColor Red
    Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Red

    $response = Read-Host "`nDo you understand and accept these risks? (yes/no)"
    if ($response -ne "yes") {
        Write-Host "Deployment cancelled." -ForegroundColor Yellow
        exit 0
    }
}

# Main execution
Show-SecurityWarning
Test-Prerequisites

switch ($Mode) {
    "Local" {
        Build-Application
        Deploy-Local
    }
    "Docker" {
        Deploy-Docker
    }
    "Build" {
        Build-Application
        Write-Host "`n✓ Build completed. Run with -Mode Local or Docker to deploy." -ForegroundColor Green
    }
}