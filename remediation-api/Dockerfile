FROM mcr.microsoft.com/dotnet/sdk:10.0-noble@sha256:8e275ae10c1e25bad09a33afd15ae38a96fb8c7b7183b3a158a35d58e4dd46da AS build
WORKDIR /src
COPY RemediationApi.csproj ./
RUN dotnet restore
COPY . ./
RUN dotnet publish -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble@sha256:70aed2775011f119f2f2cca25a498b252db7bd67e6a683fd2b76ac729c21e784
USER root
# BEGIN SECURITY UPDATES
# END SECURITY UPDATES
WORKDIR /app
COPY --from=build /app ./
USER $APP_UID
EXPOSE 8080
ENTRYPOINT ["dotnet", "RemediationApi.dll"]
