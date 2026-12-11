/*
 * Copyright 2002-2019 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.web.servlet.function;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Optional;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.web.context.support.ServletContextResource;
import org.springframework.web.testfixture.servlet.MockHttpServletRequest;
import org.springframework.web.testfixture.servlet.MockServletContext;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Arjen Poutsma
 */
public class PathResourceLookupFunctionTests {

	@Test
	public void normal() throws Exception {
		ClassPathResource location =
				new ClassPathResource("org/springframework/web/servlet/function/");

		PathResourceLookupFunction function =
				new PathResourceLookupFunction("/resources/**", location);

		MockHttpServletRequest servletRequest =
				new MockHttpServletRequest("GET", "/resources/response.txt");
		ServerRequest request = new DefaultServerRequest(servletRequest, Collections.emptyList());

		Optional<Resource> result = function.apply(request);
		assertThat(result.isPresent()).isTrue();

		File expected = new ClassPathResource("response.txt", getClass()).getFile();
		assertThat(result.get().getFile()).isEqualTo(expected);
	}

	@Test
	public void subPath() throws Exception {
		ClassPathResource location =
				new ClassPathResource("org/springframework/web/servlet/function/");

		PathResourceLookupFunction function =
				new PathResourceLookupFunction("/resources/**", location);

		MockHttpServletRequest servletRequest =
				new MockHttpServletRequest("GET", "/resources/child/response.txt");
		ServerRequest request = new DefaultServerRequest(servletRequest, Collections.emptyList());

		Optional<Resource> result = function.apply(request);
		assertThat(result.isPresent()).isTrue();

		File expected =
				new ClassPathResource("org/springframework/web/servlet/function/child/response.txt")
						.getFile();
		assertThat(result.get().getFile()).isEqualTo(expected);
	}

	@Test
	public void notFound() {
		ClassPathResource location =
				new ClassPathResource("org/springframework/web/reactive/function/server/");

		PathResourceLookupFunction function =
				new PathResourceLookupFunction("/resources/**", location);

		MockHttpServletRequest servletRequest =
				new MockHttpServletRequest("GET", "/resources/foo.txt");
		ServerRequest request = new DefaultServerRequest(servletRequest, Collections.emptyList());

		Optional<Resource> result = function.apply(request);
		assertThat(result.isPresent()).isFalse();
	}

	@Test  // CVE-2024-38816
	public void fileSystemResourceWithEncodedTraversal(@TempDir Path temporaryFolder) throws Exception {
		Files.write(temporaryFolder.resolve("secret.txt"), "secret".getBytes(StandardCharsets.UTF_8));
		Path locationFolder = Files.createDirectory(temporaryFolder.resolve("public"));
		Files.createDirectory(locationFolder.resolve("child"));
		Files.write(locationFolder.resolve("response.txt"), "public".getBytes(StandardCharsets.UTF_8));
		Files.write(locationFolder.resolve("foo bar.txt"), "public".getBytes(StandardCharsets.UTF_8));

		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**",
				new FileSystemResource(locationFolder.toString() + "/"));

		// Resources under the location are still served, encoded names included
		Optional<Resource> result = function.apply(request("/resources/response.txt"));
		assertThat(result.isPresent()).isTrue();
		assertThat(result.get().getFile()).isEqualTo(locationFolder.resolve("response.txt").toFile());

		result = function.apply(request("/resources/foo%20bar.txt"));
		assertThat(result.isPresent()).isTrue();
		assertThat(result.get().getFile()).isEqualTo(locationFolder.resolve("foo bar.txt").toFile());

		// The servlet lookup path is decoded once already, so the request needs a
		// double encoded "//" ahead of "../" for the lookup function to decode it:
		// StringUtils#cleanPath cancels the ".." against the empty path segment,
		// while the file system collapses "//" and escapes the location
		assertThat(function.apply(request("/resources/%252F%252F..%252Fsecret.txt"))).isEmpty();
		assertThat(function.apply(request("/resources/%252F%252F%252E%252E%252Fsecret.txt"))).isEmpty();
		assertThat(function.apply(request("/resources/child/%252F..%252F..%252Fsecret.txt"))).isEmpty();
		assertThat(function.apply(request("/resources/child%252F%252F..%252F..%252Fsecret.txt"))).isEmpty();

		// Double encoded "../"
		assertThat(function.apply(request("/resources/%252E%252E%252Fsecret.txt"))).isEmpty();
		assertThat(function.apply(request("/resources/child/%252E%252E%252F%252E%252E%252Fsecret.txt"))).isEmpty();
	}

	@Test  // CVE-2024-38819
	public void rejectsEncodedPathTraversal(@TempDir Path temporaryFolder) throws Exception {
		Files.write(temporaryFolder.resolve("secret.txt"), "secret".getBytes(StandardCharsets.UTF_8));
		Path locationFolder = Files.createDirectory(temporaryFolder.resolve("public"));
		Files.write(locationFolder.resolve("response.txt"), "public".getBytes(StandardCharsets.UTF_8));

		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**",
				new FileSystemResource(locationFolder.toString() + "/"));

		// A legitimate resource under the location is still served
		assertThat(function.apply(request("/resources/response.txt"))).isPresent();

		// Encoded "//../": StringUtils#cleanPath cancels the ".." against the empty
		// path segment, while the file system does not, escaping the location
		assertThat(function.apply(request("/resources/%252F%252F..%252Fsecret.txt"))).isEmpty();
		assertThat(function.apply(request("/resources/%252F%252F%252E%252E%252Fsecret.txt"))).isEmpty();
		assertThat(function.apply(request("/resources/%2F%2F%2E%2E%2Fsecret.txt"))).isEmpty();

		// Encoded and double encoded "../"
		assertThat(function.apply(request("/resources/%2E%2E%2Fsecret.txt"))).isEmpty();
		assertThat(function.apply(request("/resources/%252E%252E%252Fsecret.txt"))).isEmpty();
		assertThat(function.apply(request("/resources/%2E%2E%2F%2E%2E%2Fsecret.txt"))).isEmpty();
	}

	@Test  // CVE-2024-38819
	public void rejectsPathTraversalThroughSymbolicLink(@TempDir Path temporaryFolder) throws Exception {
		Files.write(temporaryFolder.resolve("secret.txt"), "secret".getBytes(StandardCharsets.UTF_8));
		Path linkedFolder = Files.createDirectory(temporaryFolder.resolve("linked"));
		Files.write(linkedFolder.resolve("response.txt"), "public".getBytes(StandardCharsets.UTF_8));
		Path locationFolder = Files.createDirectory(temporaryFolder.resolve("public"));
		Files.createSymbolicLink(locationFolder.resolve("link"), linkedFolder);

		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**",
				new FileSystemResource(locationFolder.toString() + "/"));

		// Resources reachable through the symbolic link are still served
		Optional<Resource> result = function.apply(request("/resources/link/response.txt"));
		assertThat(result.isPresent()).isTrue();
		assertThat(result.get().getFile()).isEqualTo(locationFolder.resolve("link").resolve("response.txt").toFile());

		// "link/.." resolves to the parent of the link target on the file system, while
		// StringUtils#cleanPath lexically cancels the ".." against the "link" segment
		assertThat(function.apply(request("/resources/link/../secret.txt"))).isEmpty();
		assertThat(function.apply(request("/resources/link/%2e%2e/secret.txt"))).isEmpty();
		assertThat(function.apply(request("/resources/link/%2E%2E/secret.txt"))).isEmpty();
		assertThat(function.apply(request("/resources/link/%252E%252E/secret.txt"))).isEmpty();
		assertThat(function.apply(request("/resources/link%252F%252E%252E%252Fsecret.txt"))).isEmpty();
	}

	@Test
	public void servletContextResource() throws Exception {
		MockServletContext servletContext =
				new MockServletContext("org/springframework/web/servlet/function", new DefaultResourceLoader());

		PathResourceLookupFunction function =
				new PathResourceLookupFunction("/resources/**", new ServletContextResource(servletContext, "/"));

		Optional<Resource> result = function.apply(request("/resources/response.txt"));
		assertThat(result.isPresent()).isTrue();
		assertThat(result.get()).isInstanceOf(ServletContextResource.class);
		assertThat(((ServletContextResource) result.get()).getPath()).isEqualTo("/response.txt");

		result = function.apply(request("/resources/child/response.txt"));
		assertThat(result.isPresent()).isTrue();
		assertThat(((ServletContextResource) result.get()).getPath()).isEqualTo("/child/response.txt");

		assertThat(function.apply(request("/resources/%252E%252E%252Fresponse.txt"))).isEmpty();
	}

	private static ServerRequest request(String requestUri) {
		MockHttpServletRequest servletRequest = new MockHttpServletRequest("GET", requestUri);
		return new DefaultServerRequest(servletRequest, Collections.emptyList());
	}

	@Test
	public void composeResourceLookupFunction() throws Exception {
		ClassPathResource defaultResource = new ClassPathResource("response.txt", getClass());

		Function<ServerRequest, Optional<Resource>> lookupFunction =
				new PathResourceLookupFunction("/resources/**",
						new ClassPathResource("org/springframework/web/servlet/function/"));

		Function<ServerRequest, Optional<Resource>> customLookupFunction =
				lookupFunction.andThen((Optional<Resource> optionalResource) -> {
					if (optionalResource.isPresent()) {
						return optionalResource;
					}
					else {
						return Optional.of(defaultResource);
					}
				});

		MockHttpServletRequest servletRequest = new MockHttpServletRequest("GET", "/resources/foo");
		ServerRequest request = new DefaultServerRequest(servletRequest, Collections.emptyList());

		Optional<Resource> result = customLookupFunction.apply(request);
		assertThat(result.isPresent()).isTrue();

		assertThat(result.get().getFile()).isEqualTo(defaultResource.getFile());
	}

}
