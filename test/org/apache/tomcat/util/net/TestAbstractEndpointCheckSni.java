/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.util.net;

import org.junit.Assert;
import org.junit.Test;

public class TestAbstractEndpointCheckSni {

    private static NioEndpoint createEndpoint() {
        NioEndpoint endpoint = new NioEndpoint();
        endpoint.setSSLEnabled(true);
        endpoint.setStrictSni(true);

        SSLHostConfig a = new SSLHostConfig();
        a.setHostName("a.example.com");
        endpoint.addSslHostConfig(a);

        SSLHostConfig b = new SSLHostConfig();
        b.setHostName("b.example.com");
        endpoint.addSslHostConfig(b);

        endpoint.setDefaultSSLHostConfigName("a.example.com");
        return endpoint;
    }


    @Test
    public void testProtocolHostUpperCaseDifferentConfig() {
        NioEndpoint endpoint = createEndpoint();
        // Upper case protocol host name must not fall back to the default
        // SSLHostConfig (which is the one used for the SNI host name)
        Assert.assertFalse(endpoint.checkSni("a.example.com", "B.EXAMPLE.COM"));
    }


    @Test
    public void testProtocolHostLowerCaseDifferentConfig() {
        NioEndpoint endpoint = createEndpoint();
        Assert.assertFalse(endpoint.checkSni("a.example.com", "b.example.com"));
    }


    @Test
    public void testProtocolHostUpperCaseSameHost() {
        NioEndpoint endpoint = createEndpoint();
        Assert.assertTrue(endpoint.checkSni("a.example.com", "A.EXAMPLE.COM"));
    }


    @Test
    public void testNoSniUpperCaseNonDefault() {
        NioEndpoint endpoint = createEndpoint();
        Assert.assertFalse(endpoint.checkSni(null, "B.EXAMPLE.COM"));
    }
}
