import { Link } from "react-router-dom";

import useTitle from "../lib/useTitle.js";

export default function Privacy() {
  useTitle("Privacy policy — PhishNet");

  return (
    <article className="panel prose">
      <h1>Privacy policy</h1>
      <p className="muted">Last updated 24 December 2026</p>

      <ul>
        <li>You need no account. We don&apos;t ask for your name, email or phone number.</li>
        <li>There are no ads, no tracking and no cookies.</li>
        <li>Your checks are saved for 90 days. You can delete them sooner yourself.</li>
      </ul>

      <h2>What we save when you check a link</h2>
      <ul>
        <li>
          The link, without anything after a &ldquo;?&rdquo; or &ldquo;#&rdquo;. The rest of the
          address is saved, so please don&apos;t check private links, such as password resets or
          files shared only with you.
        </li>
        <li>The result, the reasons for it, and technical facts about the website.</li>
        <li>The date and time.</li>
        <li>
          A random ID made by your browser, so that <Link to="/history">History</Link> shows only
          your own checks. Links sent through Bulk check are saved without it, so they don&apos;t
          appear there.
        </li>
        <li>
          Your answer and comment, if you tell us whether a result was right. Please leave
          personal details out of the comment.
        </li>
      </ul>
      <p>We use this to show you your results, and to find and fix mistakes in our checks.</p>

      <h2>Who can see a result</h2>
      <p>
        Every result has its own web address. Anyone who has that address can open the result, for
        example because you shared it. It does not show who made the check, and we ask search
        engines not to list it.
      </p>

      <h2>What happens during a check</h2>
      <p>
        Our server opens the link, not your device, so the website sees our server and not you. The
        full link is used for this, including the part we don&apos;t save. If a link was made only
        for you, its sender can notice that someone opened it.
      </p>
      <p>
        To learn a website&apos;s age, we ask public domain registries about its name. We download
        the scam lists to our own server, so their makers don&apos;t see what you check.
      </p>

      <h2>What stays in your browser</h2>
      <p>
        Your browser stores the random ID, and your Pro key if you enter one. If you clear this
        website&apos;s data in your browser, we can no longer show you your old checks. They are
        still deleted after 90 days.
      </p>

      <h2>Your IP address</h2>
      <p>
        We use it to limit how many checks one connection can make per minute. It stays in our
        server&apos;s memory and is not saved with your checks. Our hosting company may keep
        technical logs of its own that include it.
      </p>

      <h2>Companies that run our service</h2>
      <p>
        Render runs our website and Neon stores the saved checks. Their servers may be outside your
        country. We don&apos;t sell your data or give it to advertisers.
      </p>

      <h2>Deleting your data</h2>
      <p>
        On the <Link to="/history">History</Link> page you can delete one check or all of them. The
        result&apos;s address stops working, and answers given about it are deleted too. Everything
        else is deleted after 90 days, or sooner if our storage is full. Our database company may
        keep a backup for a short time after that.
      </p>

      <h2>Questions and requests</h2>
      <p>
        <Link to="/contact">Write to us</Link> if you want to know what is saved, or want something
        corrected or deleted. There are no accounts, so please include the address of the result.
      </p>
      <p>If we change how we handle data, we will update this page and the date at the top.</p>
    </article>
  );
}
