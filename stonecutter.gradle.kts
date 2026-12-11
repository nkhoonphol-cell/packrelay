plugins {
    id("dev.kikugie.stonecutter")
    id("fabric-loom") version "1.10.5" apply false
}

stonecutter active "1.20.1"

stonecutter.tasks {
    order("test")
    order("buildAndCollect")
}

tasks.register("chiseledTest") {
    group = "verification"
    dependsOn(stonecutter.tasks.named("test").map { it.values })
}

tasks.register("chiseledBuild") {
    group = "build"
    dependsOn(stonecutter.tasks.named("buildAndCollect").map { it.values })
}
