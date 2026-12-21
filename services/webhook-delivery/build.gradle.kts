repositories { mavenCentral() }

configurations.configureEach { exclude(group = "net.jqwik", module = "jqwik") }
