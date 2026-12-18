/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.http;

import org.junit.Assert;
import org.junit.Test;

/*
 * Long runs of '/', "/./" and "/../" must be normalized in a single pass rather than in O(n^2) time.
 */
public class TestRequestUtilNormalizeLongPath {

    private static final int COUNT = 100000;

    @Test(timeout = 30000)
    public void testManySlashes() {
        StringBuilder input = new StringBuilder("/a");
        for (int i = 0; i < COUNT; i++) {
            input.append('/');
        }
        input.append('b');
        Assert.assertEquals("/a/b", RequestUtil.normalize(input.toString()));
    }


    @Test(timeout = 30000)
    public void testManyCurrentDirectorySegments() {
        StringBuilder input = new StringBuilder("/a");
        for (int i = 0; i < COUNT; i++) {
            input.append("/.");
        }
        input.append("/b");
        Assert.assertEquals("/a/b", RequestUtil.normalize(input.toString()));
    }


    @Test(timeout = 30000)
    public void testManyParentDirectorySegments() {
        StringBuilder input = new StringBuilder();
        for (int i = 0; i < COUNT; i++) {
            input.append("/x");
        }
        for (int i = 1; i < COUNT; i++) {
            input.append("/..");
        }
        Assert.assertEquals("/x", RequestUtil.normalize(input.toString()));
    }


    @Test(timeout = 30000)
    public void testManyParentDirectorySegmentsOutsideContext() {
        StringBuilder input = new StringBuilder();
        for (int i = 0; i < COUNT; i++) {
            input.append("/x");
        }
        for (int i = 0; i <= COUNT; i++) {
            input.append("/..");
        }
        Assert.assertNull(RequestUtil.normalize(input.toString()));
    }
}
