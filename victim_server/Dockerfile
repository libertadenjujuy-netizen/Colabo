# Build stage
FROM mcr.microsoft.com/dotnet/sdk:6.0 AS build
WORKDIR /src

COPY ["VictimApp.csproj", "./"]
RUN dotnet restore "VictimApp.csproj"

COPY . .
RUN dotnet publish "VictimApp.csproj" -c Release -o /app/publish /p:UseAppHost=false

# Runtime stage
FROM mcr.microsoft.com/dotnet/aspnet:6.0-bookworm-slim AS runtime

# Instalar herramientas adicionales para simular servidor real
RUN apt-get update && apt-get install -y \
    sqlite3 \
    curl \
    net-tools \
    iputils-ping \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=build /app/publish .

# Crear base de datos con credenciales de ejemplo
RUN sqlite3 /app/users.db " \
CREATE TABLE users ( \
    id INTEGER PRIMARY KEY, \
    username TEXT NOT NULL, \
    password TEXT NOT NULL, \
    email TEXT, \
    full_name TEXT, \
    phone TEXT, \
    ip_address TEXT, \
    created_at TEXT \
); \
INSERT INTO users VALUES (1,'admin','P@ssw0rd123!','admin@company.com','Admin User','555-0001','192.168.1.100','2024-01-01'); \
INSERT INTO users VALUES (2,'jdoe','Summer2024!','john.doe@company.com','John Doe','555-0002','192.168.1.101','2024-01-02'); \
INSERT INTO users VALUES (3,'msmith','Qwerty#2024','mary.smith@company.com','Mary Smith','555-0003','192.168.1.102','2024-01-03'); \
INSERT INTO users VALUES (4,'rjones','Monday!99','robert.jones@company.com','Robert Jones','555-0004','192.168.1.103','2024-01-04'); \
INSERT INTO users VALUES (5,'lbrown','Chocolate1!','lisa.brown@company.com','Lisa Brown','555-0005','192.168.1.104','2024-01-05'); \
"

# Crear directorio para subida de archivos
RUN mkdir -p /app/uploads

EXPOSE 80
ENTRYPOINT ["dotnet", "VictimApp.dll"]
