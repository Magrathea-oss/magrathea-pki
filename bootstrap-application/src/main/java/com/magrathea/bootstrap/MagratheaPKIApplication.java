package com.magrathea.bootstrap;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Composition root for Magrathea PKI Trust Engine.
 *
 * This class is the Spring Boot entry point for all product family assembly variants.
 * Domain, application, and infrastructure beans are wired through component scanning
 * of the bounded-context packages defined in the selected assembly module.
 *
 */
@SpringBootApplication
public class MagratheaPKIApplication {

    public static void main(String[] args) {
        if (args.length > 0 && RotateSoftwareWrappingKey.COMMAND.equals(args[0])) {
            RotateSoftwareWrappingKey.execute(args);
            return;
        }
        SpringApplication.run(MagratheaPKIApplication.class, args);
    }
}
