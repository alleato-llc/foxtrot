plugins {
    java
}

group = "com.alleato.foxtrot"
version = "0.1.0"

repositories {
    mavenCentral()
}

dependencies {
    // From-scratch ChaCha and Poly1305 on the JDK standard library only: no
    // third-party runtime dependency. foxtrot has no KDFs, so unlike dorado-java
    // there is no Bouncy Castle here. JUnit5 is a test-only dependency.
    testImplementation(platform("org.junit:junit-bom:5.10.2"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<JavaCompile> {
    options.release.set(21)
}

tasks.test {
    useJUnitPlatform()
    testLogging { events("passed", "failed", "skipped") }
}

// Two runnable jars with Main-Class manifests. After `gradle build` both
// build/libs/foxtrot.jar and build/libs/signet.jar are invokable as
// `java -jar build/libs/<name>.jar <args>`.
val foxtrotJar = tasks.register<Jar>("foxtrotJar") {
    archiveFileName.set("foxtrot.jar")
    from(sourceSets.main.get().output)
    manifest {
        attributes("Main-Class" to "com.alleato.foxtrot.cli.Foxtrot")
    }
}

val signetJar = tasks.register<Jar>("signetJar") {
    archiveFileName.set("signet.jar")
    from(sourceSets.main.get().output)
    manifest {
        attributes("Main-Class" to "com.alleato.foxtrot.cli.Signet")
    }
}

tasks.named("build") {
    dependsOn(foxtrotJar, signetJar)
}
