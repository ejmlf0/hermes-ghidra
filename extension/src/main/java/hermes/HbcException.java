package hermes;

import java.io.IOException;

/** 손상되었거나 지원하지 않는 번들 */
public class HbcException extends IOException {
    private static final long serialVersionUID = 1L;

    HbcException(String message) { super(message); }
}
