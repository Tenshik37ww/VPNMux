pluginManagement {
    repositories { google(); mavenCentral(); gradlePluginPortal() }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories { google(); mavenCentral() }
}
rootProject.name = "vpnmux-android"
include(":app")

// AmneziaWG из исходников официального репозитория (если готовая библиотека с Maven не понимает нужную версию протокола):
//   git submodule add https://github.com/amnezia-vpn/amneziawg-android android/third_party/amneziawg-android
//   (в подмодуле: git checkout v3.1.20260814), затем сборка с  -PawgSource=official
if (providers.gradleProperty("awgSource").orNull == "official") {
    includeBuild("third_party/amneziawg-android") {
        dependencySubstitution {
            substitute(module("org.vpnmux:awg-tunnel")).using(project(":tunnel"))
        }
    }
}
