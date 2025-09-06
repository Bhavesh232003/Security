package com.example.Securitydemo.config;

//import static org.springframework.security.config.Customizer.withDefaults;

import javax.sql.DataSource;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Lazy;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.JdbcUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import com.example.Securitydemo.jwt.AuthEntryPointJwt;
import com.example.Securitydemo.jwt.AuthTokenFilter;
//import com.example.Securitydemo.jwt.JwtUtils;
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
public class SecurityConfig {
	
	@Autowired
	DataSource datasource;
	
	@Autowired
	private AuthEntryPointJwt unauthorizedHandler;
	
    @Autowired
    @Lazy
    private AuthTokenFilter authTokenFilter; // Autowire the filter
	
	
	
	@Bean
     SecurityFilterChain defauSecurityFilterChain(HttpSecurity http) throws Exception{
		http.authorizeHttpRequests((requests)->requests.requestMatchers("/h2-console/**").permitAll()
				.requestMatchers("/signin").permitAll()
				.anyRequest()
				.authenticated());
		http.sessionManagement((session)
				->session.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED));
		
	http.exceptionHandling(exception->exception.authenticationEntryPoint(unauthorizedHandler));
	
	// http.formLogin(withDefaults());
	 
		http.headers(headers->headers.frameOptions(frame->frame.sameOrigin()));
		http.csrf(csrf->csrf.disable());
		http.addFilterBefore(authTokenFilter,UsernamePasswordAuthenticationFilter.class );
		//http.httpBasic(withDefaults());
		return http.build();
	}
//	@Bean
//	public UserDetailsService userDetailsService() {
//		UserDetails user1=User.withUsername("User1")
//				              .password(passwordEncoder().encode("password1"))
//				              .roles("USER")
//				              .build();
//		
//		UserDetails admin1=User.withUsername("Admin1")
//	              .password(passwordEncoder().encode("adminpass1"))
//	              .roles("ADMIN")
//	              .build();
//		JdbcUserDetailsManager userDetailsManager = new JdbcUserDetailsManager(datasource);
//		userDetailsManager.createUser(user1);
//		userDetailsManager.createUser(admin1);
//		
//		//return new InMemoryUserDetailsManager(user1,admin1);
//		return userDetailsManager;
//	}
	
	@Bean
	public UserDetailsService userDetailsService() {
		return new JdbcUserDetailsManager(datasource);
	}
	
	@Bean 
	public CommandLineRunner initData(UserDetailsService userDetailsService) {
		return args->{
			UserDetails user1=User.withUsername("User1")
		              .password(passwordEncoder().encode("password1"))
		              .roles("USER")
		              .build();

           UserDetails admin1=User.withUsername("Admin1")
                          .password(passwordEncoder().encode("adminpass1"))
                          .roles("ADMIN")
                          .build();
          JdbcUserDetailsManager userDetailsManager = new JdbcUserDetailsManager(datasource);
          userDetailsManager.createUser(user1);
          userDetailsManager.createUser(admin1);
		};
	}
	
	@Bean
	public PasswordEncoder passwordEncoder() {
		return new BCryptPasswordEncoder();
	}
	
	@Bean
	public AuthenticationManager authenticationManager(AuthenticationConfiguration builder) throws Exception {
		return builder.getAuthenticationManager();
	}
}
