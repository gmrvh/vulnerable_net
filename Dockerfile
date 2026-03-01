# Multi-stage build for VulnerableShop
FROM mcr.microsoft.com/dotnet/aspnet:7.0 AS base
WORKDIR /app
EXPOSE 80
EXPOSE 443

# Build stage
FROM mcr.microsoft.com/dotnet/sdk:7.0 AS build
WORKDIR /src

# Copy project files
COPY ["VulnerableShop.Web/VulnerableShop.Web.csproj", "VulnerableShop.Web/"]
COPY ["VulnerableShop.Core/VulnerableShop.Core.csproj", "VulnerableShop.Core/"]
COPY ["VulnerableShop.Data/VulnerableShop.Data.csproj", "VulnerableShop.Data/"]
COPY ["VulnerableShop.sln", "./"]

# Restore dependencies
RUN dotnet restore "VulnerableShop.Web/VulnerableShop.Web.csproj"

# Copy everything else
COPY . .

# Build the application
WORKDIR "/src/VulnerableShop.Web"
RUN dotnet build "VulnerableShop.Web.csproj" -c Release -o /app/build

# Publish stage
FROM build AS publish
RUN dotnet publish "VulnerableShop.Web.csproj" -c Release -o /app/publish

# Final stage
FROM base AS final
WORKDIR /app
COPY --from=publish /app/publish .

# Create uploads directory
RUN mkdir -p /app/uploads /app/wwwroot/uploads

# Set environment variables
ENV ASPNETCORE_URLS=http://+:80
ENV ASPNETCORE_ENVIRONMENT=Development

ENTRYPOINT ["dotnet", "VulnerableShop.Web.dll"]