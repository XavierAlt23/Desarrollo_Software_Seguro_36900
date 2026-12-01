package com.acme;
import java.io.ObjectInputStream;
import java.io.InputStream;
public class OrderController {
    public Object loadOrder(InputStream rawStream) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(rawStream);
        return ois.readObject();
    }
}
