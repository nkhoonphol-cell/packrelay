plugins {
    id("fabric-loom")
}

fun resolveBaseVersion(fallback: String): String {
    val envRefType = System.getenv("GITHUB_REF_TYPE")
    val envRefName = System.getenv("GITHUB_REF_NAME")
    if (envRefType == "tag" && envRefName != null && envRefName.matches(Regex("^v\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.-]+)?$"))) {
        return envRefName.removePrefix("v")
    }
    return try {
        val proc = ProcessBuilder("git", "describe", "--tags", "--long", "--match", "v*")
            .directory(rootProject.projectDir)
            .redirectErrorStream(true)
            .start()
        val out = proc.inputStream.bufferedReader().readText().trim()
        if (proc.waitFor() == 0) {
            val match = Regex("^v(\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.-]+)?)-(\\d+)-g[0-9a-f]+$").matchEntire(out)
            if (match != null) {
                val tagVer = match.groupValues[1]
                val commitsAhead = match.groupValues[2].toInt()
                if (commitsAhead == 0) tagVer else "$tagVer-dev.$commitsAhead"
            } else {
                fallback
            }
        } else {
            fallback
        }
    } catch (_: Exception) {
        fallback
    }
}

val mcVersion = stonecutter.current.version
val modVersion = resolveBaseVersion(project.property("mod_version").toString())
val mcRange = project.property("mc_range").toString()
val loaderMin = project.property("loader_min").toString()
val javaVersion = if (stonecutter.eval(mcVersion, ">=1.20.5")) 21 else 17
val mixinCompat = "JAVA_$javaVersion"

group = "com.packrelay"
version = "$modVersion+$mcVersion"

base {
    archivesName.set("packrelay")
}

repositories {
    mavenCentral()
}

loom {
    runs {
        named("server") {
            runDir("run/server")
        }
        named("client") {
            runDir("run/client")
            project.findProperty("packrelay.quickPlay")?.toString()?.takeIf { it.isNotBlank() }?.let {
                programArgs("--quickPlayMultiplayer", it)
            }
        }
    }
}

dependencies {
    minecraft("com.mojang:minecraft:${project.property("minecraft_version")}")
    mappings("net.fabricmc:yarn:${project.property("yarn_mappings")}:v2")
    modImplementation("net.fabricmc:fabric-loader:${project.property("loader_version")}")
    modImplementation("net.fabricmc.fabric-api:fabric-api:${project.property("fabric_version")}")

    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.processResources {
    val props = mapOf(
        "version" to project.version.toString(),
        "mc_range" to mcRange,
        "java_version" to javaVersion.toString(),
        "loader_min" to loaderMin,
        "mixin_compat" to mixinCompat
    )
    inputs.properties(props)
    filesMatching(listOf("fabric.mod.json", "packrelay.mixins.json")) {
        expand(props)
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(javaVersion)
    options.encoding = "UTF-8"
}

java {
    val compat = JavaVersion.toVersion(javaVersion)
    sourceCompatibility = compat
    targetCompatibility = compat
}

tasks.jar {
    from(rootProject.file("LICENSE")) {
        rename { "${it}_${project.base.archivesName.get()}" }
    }
    from(rootProject.file("COPYING.GPL")) {
        rename { "${it}_${project.base.archivesName.get()}" }
    }
}

tasks.test {
    useJUnitPlatform()
}

tasks.register<Copy>("buildAndCollect") {
    group = "build"
    dependsOn(tasks.named("build"))
    from(tasks.named("remapJar"))
    into(rootProject.layout.buildDirectory.dir("libs"))
}
